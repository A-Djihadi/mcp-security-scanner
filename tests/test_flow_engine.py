"""What the flow engine follows, and what it must leave alone (ADR-0013).

Each group pairs flaws with their safe neighbours: a fix cannot pass by
switching a rule off, nor by reporting everything.
"""

from __future__ import annotations

import textwrap
import time

import pytest

from mcpsec.engine import RuleEngine
from mcpsec.model import SourceLocation, Target, TargetKind
from mcpsec.rules import build_default_registry
from mcpsec.rules import taint as taint_rules
from mcpsec.taint import analyze_python, count_tool_handlers

IMPORTS = """
import asyncio, functools, html, os, shlex, sqlite3, subprocess, uuid, ipaddress
import pandas as pd
import sqlalchemy as sa
from typing import Annotated, Any, Literal, Optional, Union
from concurrent.futures import ThreadPoolExecutor
from pydantic import BeforeValidator, Field, SkipValidation
from psycopg import sql
from sqlalchemy import bindparam, delete, insert, select, text, update
from fastmcp import Context, FastMCP
from .store import Account, conn, pipeline
mcp = FastMCP("demo")
db = sqlite3.connect("demo.db")
"""

SHELL, ARGS, SQL, CODE = (
    "FLOW-shell-injection",
    "FLOW-argument-injection",
    "FLOW-sql-injection",
    "FLOW-code-eval",
)


def tool(body: str, params: str = "name: str") -> str:
    """An async generator-friendly MCP tool with the given body."""
    return f"@mcp.tool()\nasync def handler({params}):\n" + textwrap.indent(
        textwrap.dedent(body).strip("\n"), "    "
    )


def rules_of(source: str) -> set[str]:
    return {finding.rule_id for finding in analyze_python(IMPORTS + source + "\n")}


def levels_of(source: str) -> list[tuple[str, str]]:
    target = Target(
        kind=TargetKind.PYTHON_SOURCE,
        name="m.py",
        location=SourceLocation(path="m.py"),
        payload={"source": IMPORTS + source + "\n"},
    )
    return [(f.rule_id, f.level) for f in RuleEngine(build_default_registry()).run([target])]


def cases(*pairs):
    return pytest.mark.parametrize("source", [pytest.param(p[1], id=p[0]) for p in pairs])


# --- Speed --------------------------------------------------------------------


def test_one_file_is_analyzed_once_for_all_the_rules(monkeypatch):
    from mcpsec.taint import analyzer

    calls = []
    real = analyzer.ast.parse
    monkeypatch.setattr(analyzer.ast, "parse", lambda *a, **k: calls.append(a) or real(*a, **k))
    assert levels_of(tool("os.system(name)  # analyzed once")) == [(SHELL, "error")]
    assert len(calls) == 1
    assert taint_rules.FLOWShellInjection().id == SHELL


def _seconds(source: str) -> tuple[float, set[str]]:
    start = time.perf_counter()
    found = rules_of(source)
    return time.perf_counter() - start, found


def test_long_chain_of_returns_is_followed_quickly():
    chain = "".join(f"def f{i}(r):\n    return f{i + 1}(r)\n" for i in range(1200))
    chain += "def f1200(req):\n    return req.params['cmd']\ndef main(r):\n    os.system(f0(r))\n"
    seconds, found = _seconds(chain)
    assert found == {SHELL}
    assert seconds < 5


def test_long_chain_of_calls_is_followed_quickly():
    chain = "".join(f"def f{i}(v):\n    f{i + 1}(v)\n" for i in range(3000))
    chain += "def f3000(v):\n    os.system(v)\n"
    seconds, found = _seconds(chain + tool("f0(name)"))
    assert found == {SHELL}
    assert seconds < 5


def test_two_calls_per_function_do_not_explode():
    ladder = "".join(f"def g{i}(a, b):\n    g{i + 1}(b, a)\n    g{i + 1}(a, a)\n" for i in range(80))
    seconds, found = _seconds(ladder + "def g80(a, b):\n    os.system(b)\n" + tool("g0(name, 'k')"))
    assert found == {SHELL}
    assert seconds < 5


def test_long_chain_of_methods_is_read_once():
    seconds, found = _seconds(tool("os.system(name" + ".strip()" * 60 + ")"))
    assert found == {SHELL}
    assert seconds < 2


def test_list_growing_through_recursion_ends():
    source = "def grow(cmd):\n    subprocess.run(cmd)\n    grow(cmd + ['-v'])\n    grow(['nice'] + cmd)\n"
    seconds, found = _seconds(source + tool("grow(['ping', name])"))
    assert SHELL in found or ARGS in found
    assert seconds < 5


def _many(line: str, count: int = 6000) -> str:
    return "\n".join(line.format(i=i) for i in range(count)) + "\n"


@cases(
    ("if", _many("v{i} = name") + _many("if v{i}: v{i} = 1")),
    ("try", _many("try: v{i} = name\nexcept ValueError: pass")),
    ("one try", "try:\n    pass\n" + _many("except E{i}: v{i} = name")),
    ("match", _many("v{i} = name") + "match name:\n" + _many("    case 'c{i}': v{i} = 1")),
    ("loop", _many("v{i} = name") + _many("for w in name: v{i} = w")),
    ("break", "for w in name:\n" + _many("    v{i} = w\n    if w: break")),
    ("class", _many("v{i} = name") + _many("class C{i}: v{i} = 1")),
)
def test_a_branch_costs_what_it_changes(source):
    seconds, found = _seconds(tool(source + "os.system(name)"))
    assert found == {SHELL}
    assert seconds < 8


@cases(
    ("one branch protects", "if flag:\n    name = int(name)"),
    ("one branch taints", "cmd = 'ls'\nif flag:\n    cmd = name\nname = cmd"),
    ("only one path sets it", "if flag:\n    cmd = name\nname = cmd"),
    ("stopped before the protection", "try:\n    name = int(name)\nexcept ValueError:\n    pass"),
    ("tainted before the exception", "a = 1\ntry:\n    a = name\n    a = a + 1 / 0\nexcept E:\n    name = a"),
    ("else of a try", "a = 1\ntry:\n    pass\nexcept E:\n    pass\nelse:\n    a = name\nname = a"),
    ("break before the protection", "for i in y:\n    if i:\n        break\n    name = int(name)"),
    ("taint kept by a break", "a = 1\nfor i in y:\n    if i:\n        a = name\n        break\n    a = 1\nname = a"),
    ("taint kept by a nested break", "a = 1\nwhile y:\n    try:\n        if y:\n            a = name\n            continue\n    except E:\n        pass\n    a = 1\nname = a"),
    ("taint kept by the first of two breaks", "a = 1\nfor i in y:\n    if i:\n        a = name\n        break\n    if y:\n        break\nname = a"),
    ("taint kept by an outer continue", "a = 1\nfor i in y:\n    a = name\n    for j in y:\n        break\n    if i:\n        continue\n    a = 1\nname = a"),
    ("second turn", "a = b = 1\nfor i in y:\n    b = a\n    a = name\nname = b"),
    ("no case matches", "match y:\n    case 1:\n        name = int(name)"),
    ("a class body hides nothing", "class C:\n    name = 1"),
    ("a comprehension hides nothing", "if y:\n    [name for name in range(3)]"),
)
def test_a_value_tainted_on_one_path_stays_tainted(source):
    assert rules_of(tool(source + "\nos.system(f'x {name}')")) == {SHELL}


@cases(
    ("both branches", "if flag:\n    name = int(name)\nelse:\n    name = 0"),
    ("the other branch leaves", "if not flag:\n    return\nelse:\n    name = int(name)"),
    ("try and handler", "try:\n    name = int(name)\nexcept ValueError:\n    name = 0"),
    ("handler leaves", "try:\n    name = int(name)\nexcept ValueError:\n    raise"),
    ("nested", "if flag:\n    if y:\n        name = 1\n    else:\n        name = 2\nelse:\n    name = 3"),
    ("every case", "match y:\n    case 1:\n        name = 1\n    case _:\n        name = 2"),
)
def test_a_value_protected_on_every_path_is_clean(source):
    assert rules_of(tool(source + "\nos.system(f'x {name}')")) == set()


# --- The dangerous call sits inside a larger expression or statement ------------


@cases(
    ("comparison", tool("return os.system('host ' + name) == 0")),
    ("chained comparison", tool("return 0 <= os.system(name) < 2")),
    ("negation", tool("return not subprocess.call(name, shell=True)")),
    ("list comprehension", tool("return [os.popen(n).read() for n in name.split()]")),
    ("comprehension filter", tool("return [n for n in name.split() if os.system(n) == 0]")),
    ("comprehension source", tool("return [line for line in os.popen(name)]")),
    ("dict comprehension", tool("return {n: os.system(n) for n in name.split()}")),
    ("generator", tool("return any(os.system(n) for n in name.split())")),
    ("while test", tool("while os.system(name):\n    pass")),
    ("while comparison", tool("while os.system(name) != 0:\n    pass")),
    ("yield", tool("yield os.popen(name).read()")),
    ("yield in assignment", tool("got = yield os.popen(name).read()")),
    ("except star", tool("try:\n    pass\nexcept* ValueError:\n    os.system(name)")),
    ("finally", tool("try:\n    pass\nfinally:\n    os.system(name)")),
    ("raise", tool("raise RuntimeError(os.popen(name).read())")),
    ("assert message", tool("assert name, os.popen(name).read()")),
    ("delete", tool("del cache[os.system(name)]")),
    ("subscript index", tool("return TABLE[os.system(name)]")),
    ("slice", tool("return TABLE[os.system(name):]")),
    ("lambda", tool("return lambda: os.system(name)")),
    ("lambda default", tool("return lambda c=name: os.system(c)")),
    ("conditional test", tool("return 1 if os.system(name) else 2")),
    ("format spec", tool("return f'{1:{os.system(name)}}'")),
    ("decorator argument", tool("@wrap(os.system(name))\ndef inner():\n    pass")),
    ("default argument", tool("def inner(v=os.system(name)):\n    pass")),
    ("class body", tool("class Inner:\n    out = os.system(name)")),
    ("assignment target", tool("cache[os.system(name)] = 1")),
    ("for loop source", tool("for line in os.popen(name):\n    pass")),
    ("case guard", tool("match name:\n    case str() if os.system(name):\n        pass")),
    ("second turn of a loop", tool("cmd = 'ls'\nfor _ in range(2):\n    os.system(cmd)\n    cmd = name")),
)
def test_a_shell_call_is_seen_wherever_it_sits(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("comparison", tool("return os.system('uptime') == len(name)")),
    ("comprehension over input", tool("return [os.system('uptime') for _ in name]")),
    ("comprehension variable ends with it", tool("n = 'ls'\nx = [n for n in name]\nos.system(n)")),
    ("lambda parameter hides the input", tool("f = lambda name: os.system(name)\nreturn f('ls')")),
    ("lookup in a fixed table", "TABLE = {'a': 'ls'}\n" + tool("os.system(TABLE[name])")),
    ("get in a fixed table", "TABLE = {'a': 'ls'}\n" + tool("os.system(TABLE.get(name, 'ls'))")),
    ("replaced by a constant", tool("name = 'ls'\nos.system(name)")),
)
def test_a_fixed_command_next_to_input_is_silent(source):
    assert rules_of(source) == set()


def test_get_falls_back_to_the_input():
    assert rules_of("TABLE = {'a': 'ls'}\n" + tool("os.system(TABLE.get(name, name))")) == {SHELL}


# --- Other ways to start the same thing -----------------------------------------


@cases(
    ("args keyword", tool("subprocess.Popen(args='ls ' + name, shell=True)")),
    ("args keyword, list", tool("subprocess.run(args=['sh', '-c', name])")),
    ("command keyword", tool("os.system(command='ls ' + name)")),
    ("cmd keyword", tool("subprocess.getoutput(cmd=name)")),
    ("asyncio shell", tool("await asyncio.create_subprocess_shell('ls ' + name)")),
    ("asyncio shell keyword", tool("await asyncio.create_subprocess_shell(cmd=name)")),
    ("asyncio.subprocess", tool("await asyncio.subprocess.create_subprocess_shell(name)")),
    ("asyncio exec, shell", tool("await asyncio.create_subprocess_exec('bash', '-c', name)")),
    ("asyncio exec, program", tool("await asyncio.create_subprocess_exec(name, '-v')")),
    ("asyncio exec, spread", tool("await asyncio.create_subprocess_exec(*name.split())")),
    ("asyncio exec, program keyword", tool("await asyncio.create_subprocess_exec(program=name)")),
    ("to_thread", tool("await asyncio.to_thread(os.system, 'ls ' + name)")),
    ("to_thread, args keyword", tool("await asyncio.to_thread(subprocess.run, args=name, shell=True)")),
    ("to_thread, lambda", tool("await asyncio.to_thread(lambda: os.system(name))")),
    ("to_thread, partial", tool("await asyncio.to_thread(functools.partial(os.system, name))")),
    ("run_in_executor", tool("loop = asyncio.get_event_loop()\nawait loop.run_in_executor(None, os.popen, name)")),
    ("run_in_executor, helper", "def go(c):\n    os.system(c)\n" + tool("await asyncio.get_event_loop().run_in_executor(None, go, name)")),
    ("submit", tool("ThreadPoolExecutor().submit(os.system, name)")),
    ("map", tool("list(map(os.system, name.split()))")),
)
def test_another_way_to_start_a_shell_is_an_error(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("asyncio exec", tool("await asyncio.create_subprocess_exec('ping', '-c1', name)")),
    ("asyncio exec, spread", tool("await asyncio.create_subprocess_exec('ping', *name.split())")),
    ("args keyword", tool("subprocess.run(args=['ping', name])")),
    ("to_thread", tool("await asyncio.to_thread(subprocess.run, ['ping', name])")),
)
def test_input_after_a_fixed_program_is_an_argument(source):
    assert rules_of(source) == {ARGS}


@cases(
    ("to_thread", tool("await asyncio.to_thread(os.system, 'ls')\nreturn name")),
    ("other keyword", tool("subprocess.run(args=['env'], input=name)")),
    ("asyncio exec, input elsewhere", tool("await asyncio.create_subprocess_exec('cat', cwd=name)")),
    ("quoted by map", tool("os.system('ls ' + ' '.join(map(shlex.quote, name.split())))")),
    ("quoted by shlex.join", tool("os.system(shlex.join(['ls', name]))")),
)
def test_a_fixed_command_started_another_way_is_silent(source):
    assert rules_of(source) == set()


@cases(
    ("executescript", tool("db.executescript('drop table ' + name)")),
    ("read_sql", tool("pd.read_sql('select * from ' + name, db)")),
    ("read_sql keyword", tool("pd.read_sql(sql='select * from ' + name, con=db)")),
    ("read_sql_query", tool("pd.read_sql_query(name, db)")),
    ("execute keyword", tool("conn.execute(statement='select ' + name)")),
    ("to_thread", tool("await asyncio.to_thread(db.execute, 'select ' + name)")),
)
def test_other_sql_calls_are_errors(source):
    assert levels_of(source) == [(SQL, "error")]


def test_read_sql_with_parameters_is_silent():
    assert rules_of(tool("pd.read_sql('select * from t where n = ?', db, params=(name,))")) == set()


# --- A protection only counts against its own danger -----------------------------


@cases(
    ("html.escape, shell", tool("os.system('ls ' + html.escape(name))")),
    ("sql literal, shell", tool("os.system(sql.Literal(name))")),
    ("ip address", tool("os.system(f'ping {ipaddress.ip_address(name)}')")),
    ("redefined int", "def int(v):\n    return v\n" + tool("os.system(int(name))")),
    ("imported float", "from .numbers import float\n" + tool("os.system(float(name))")),
    ("assigned len", "len = str\n" + tool("os.system(len(name))")),
    ("quoted on one path only", tool("if len(name) > 3:\n    name = shlex.quote(name)\nos.system(name)")),
    ("quoted after use", tool("os.system(name)\nname = shlex.quote(name)")),
    ("quoted in the try body", tool("try:\n    name = shlex.quote(name)\nexcept TypeError:\n    pass\nos.system(name)")),
)
def test_a_protection_against_something_else_leaves_the_shell_open(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("html.escape", tool("db.execute('select ' + html.escape(name))")),
    ("shlex.quote", tool("db.execute('select ' + shlex.quote(name))")),
)
def test_a_protection_against_something_else_leaves_sql_open(source):
    assert rules_of(source) == {SQL}


def test_shlex_quote_does_not_protect_eval():
    assert rules_of(tool("eval(shlex.quote(name))")) == {CODE}


@cases(
    ("shlex.quote", tool("os.system('ls ' + shlex.quote(name))")),
    ("shlex.quote on the variable", tool("name = shlex.quote(name)\nos.system('ls ' + name)")),
    ("shlex.quote then sh -c", tool("subprocess.run(['sh', '-c', 'ls ' + shlex.quote(name)])")),
    ("int", tool("os.system(f'kill {int(name)}')")),
    ("int on the variable", tool("name = int(name)\nos.system(f'kill {name}')")),
    ("float", tool("os.system('sleep ' + str(float(name)))")),
    ("len", tool("os.system(f'echo {len(name)}')")),
    ("UUID", "from uuid import UUID\n" + tool("os.system(f'show {UUID(name).hex}')")),
    ("sql identifier", tool("db.execute(sql.SQL('select * from {}').format(sql.Identifier(name)))")),
    ("generated marks", tool("db.execute(f\"select {','.join('?' for _ in name)}\", name)")),
    ("numbered marks", tool("marks = [f':p{i}' for i, _ in enumerate(name)]\ndb.execute('select ' + ','.join(marks))")),
)
def test_a_real_protection_is_silent(source):
    assert rules_of(source) == set()


def test_enumerate_keeps_the_value_tainted():
    assert rules_of(tool("for i, part in enumerate(name):\n    os.system(part)")) == {SHELL}


# --- The dangerous call is in another function of the file ------------------------

RUN = "def run(label, cmd='ls'):\n    return subprocess.run(cmd, shell=True)\n"


def test_every_sink_has_a_word_that_starts_the_analysis():
    from mcpsec.taint import analyzer, names

    raw_text = [f"{module}.text" for module in ("sqlalchemy", "sqlmodel")]
    sql = names.ONLY_DATABASES | names.QUERY_HELPERS | names.FETCHERS | {"execute"}
    for sink in (*names.SHELL_SINKS, *names.CODE_SINKS, *sql, *raw_text):
        assert analyzer._SINK_WORD.search(sink), sink


@cases(
    ("positional", RUN + tool("run('a', name)")),
    ("keyword", RUN + tool("run(cmd='ls ' + name, label='a')")),
    ("spread", RUN + tool("run(*name.split())")),
    ("double spread", RUN + tool("run(**{'cmd': name})")),
    ("vararg", "def run(*parts):\n    os.system(' '.join(parts))\n" + tool("run('ls', name)")),
    ("kwarg", "def run(**options):\n    os.system(options['cmd'])\n" + tool("run(cmd=name)")),
    ("keyword only", "def run(*, cmd):\n    os.system(cmd)\n" + tool("run(cmd=name)")),
    ("defined after the tool", tool("run('a', name)") + "\n" + RUN),
    ("three levels", "def a(c):\n    b(c)\ndef b(c):\n    d(f'ls {c}')\ndef d(c):\n    os.system(c)\n" + tool("a(name)")),
    ("mutual recursion", "def a(c):\n    b(c)\ndef b(c):\n    a(c)\n    os.system(c)\n" + tool("a(name)")),
    ("method", "class Box:\n    def go(self, c):\n        os.system(c)\n    def reg(self):\n        @mcp.tool()\n        def handler(name: str):\n            self.go(name)\n"),
    ("inherited method", "class Base:\n    def go(self, c):\n        os.system(c)\nclass Box(Base):\n    @mcp.tool()\n    def handler(self, name: str):\n        self.go(name)\n"),
    ("static method", "class Box:\n    @staticmethod\n    def go(c):\n        os.system(c)\n" + tool("Box.go(name)")),
    ("class method", "class Box:\n    @classmethod\n    def go(cls, c):\n        os.system(c)\n" + tool("Box.go(name)")),
    ("module level instance", "class Box:\n    def go(self, c):\n        os.system(c)\nbox = Box()\n" + tool("box.go(name)")),
    ("instance on the spot", "class Box:\n    def go(self, c):\n        os.system(c)\n" + tool("Box().go(name)")),
    ("instance from a function", "class Box:\n    def go(self, c):\n        os.system(c)\ndef box() -> Box:\n    ...\n" + tool("box().go(name)")),
    ("constructor", "class Box:\n    def __init__(self, c):\n        os.system(c)\n" + tool("Box(name)")),
    ("inner function", tool("def inner():\n    os.system(name)\ninner()")),
    ("inner function returns", tool("def inner():\n    return name\nos.system(inner())")),
    ("inner function parameter", tool("def inner(c):\n    os.system(c)\ninner(name)")),
    ("html.escape on the way", "def run(c):\n    os.system(c)\n" + tool("run(html.escape(name))")),
    ("list built for sh", "def run(cmd):\n    subprocess.run(['sh', '-c'] + cmd)\n" + tool("run([name])")),
    ("program in the list", "def run(cmd):\n    subprocess.run(cmd)\n" + tool("run([name, '-v'])")),
    ("list built elsewhere", "def build(p):\n    return [p, '-v']\n" + tool("subprocess.run(build(name))")),
)
def test_input_is_followed_into_functions_of_the_file(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("list built by the caller", "def run(cmd):\n    subprocess.run(cmd)\n" + tool("run(['git', 'log', name])")),
    ("vararg", "def git(*args):\n    subprocess.run(['git', *args])\n" + tool("git('log', name)")),
    ("whole vararg", "def run(*args):\n    subprocess.run(args)\n" + tool("run('git', name)")),
    ("list built elsewhere", "def build(p):\n    return ['git', p]\n" + tool("subprocess.run(build(name))")),
)
def test_the_shape_of_a_list_is_followed_into_functions(source):
    assert rules_of(source) == {ARGS}


@cases(
    ("constant", RUN + tool("run('a', 'uptime')\nreturn name")),
    ("other parameter", RUN + tool("run(name, 'uptime')")),
    ("other keyword", RUN + tool("run(label=name)")),
    ("quoted by the caller", RUN + tool("run('a', 'ls ' + shlex.quote(name))")),
    ("function with the same name in another scope", "def outer():\n    def run(c):\n        os.system(c)\n" + tool("run(name)")),
    ("method with the same name", "class Box:\n    def go(self, c):\n        os.system(c)\n" + tool("pipeline.go(name)")),
    ("constant after a tainted call", "def norm(v):\n    return v\n" + tool("norm(name)\nos.system(norm('ls'))")),
    ("never called from a tool", RUN + "def main(argv):\n    run('a', argv)\n" + tool("return name")),
)
def test_functions_called_with_safe_values_are_silent(source):
    assert rules_of(source) == set()


def test_a_helper_reached_from_two_tools_is_reported_once():
    second = tool("run('b', name)").replace("handler", "other")
    found = analyze_python(IMPORTS + RUN + tool("run('a', name)") + "\n" + second)
    assert [f.rule_id for f in found] == [SHELL]
    assert found[0].in_tool  # reached from a tool: never lowered as test code


# --- Tools registered without a decorator ----------------------------------------

PLAIN = "def handler(name: str):\n    os.system(name)\n"


@cases(
    ("add_tool", PLAIN + "mcp.add_tool(handler)"),
    ("add_tool with options", PLAIN + "mcp.add_tool(handler, name='h')"),
    ("add_tool keyword", PLAIN + "mcp.add_tool(fn=handler)"),
    ("tool()(f)", PLAIN + "mcp.tool()(handler)"),
    ("tool(name=)(f)", PLAIN + "mcp.tool(name='h')(handler)"),
    ("tool(f)", PLAIN + "mcp.tool(handler)"),
    ("Tool.from_function", PLAIN + "mcp.add_tool(Tool.from_function(handler))"),
    ("inside a function", PLAIN + "def register(server):\n    server.add_tool(handler)"),
    ("loop over functions", PLAIN + "for each in (handler, print):\n    mcp.add_tool(each)"),
    ("loop over a named list", PLAIN + "ALL = [handler]\nfor each in ALL:\n    mcp.tool()(each)"),
    ("method", "class Box:\n    def go(self, c: str):\n        os.system(c)\n    def reg(self):\n        mcp.add_tool(self.go)"),
)
def test_a_tool_registered_by_a_call_is_a_source(source):
    assert rules_of(source) == {SHELL}
    assert count_tool_handlers(IMPORTS + source) == 1


@cases(
    ("never registered", PLAIN),
    ("registered as a resource", PLAIN + "mcp.add_resource(handler)"),
    ("other function registered", PLAIN + "def ok(name: str):\n    return name\nmcp.add_tool(ok)"),
)
def test_a_plain_function_is_not_a_source(source):
    assert rules_of(source) == set()


# --- Values added to a container ---------------------------------------------------


@cases(
    ("append", tool("parts = ['ls']\nparts.append(name)\nos.system(' '.join(parts))")),
    ("append in a branch", tool("parts = ['ls']\nif name:\n    parts.append(name)\nos.system(' '.join(parts))")),
    ("extend", tool("parts = []\nparts.extend(name.split())\nos.system(' '.join(parts))")),
    ("insert", tool("parts = ['-l']\nparts.insert(0, name)\nsubprocess.run(parts)")),
    ("add", tool("parts = set()\nparts.add(name)\nos.system(' '.join(parts))")),
    ("key", tool("options = {}\noptions['c'] = name\nos.system(options['c'])")),
    ("nested key", tool("options = {'a': {}}\noptions['a']['c'] = name\nos.system(options['a']['c'])")),
    ("update keyword", tool("options = {}\noptions.update(c=name)\nos.system(options['c'])")),
    ("update dict", tool("options = {}\noptions.update({'c': name})\nos.system(options['c'])")),
    ("setdefault", tool("options = {}\noptions.setdefault('c', name)\nos.system(options['c'])")),
    ("attribute", tool("job.command = name\nos.system(job.command)")),
    ("list on an attribute", tool("job.parts.append(name)\nos.system(' '.join(job.parts))")),
    ("augmented", tool("parts = ['ls']\nparts += [name]\nos.system(' '.join(parts))")),
    ("bash -c then append", tool("cmd = ['bash', '-c']\ncmd.append(name)\nsubprocess.run(cmd)")),
)
def test_a_container_keeps_what_is_added_to_it(source):
    assert rules_of(source) == {SHELL}


def test_append_after_a_fixed_program_is_an_argument():
    assert rules_of(tool("cmd = ['ping']\ncmd.append(name)\nsubprocess.run(cmd)")) == {ARGS}


@cases(
    ("constant added", tool("parts = ['ls']\nparts.append('-l')\nos.system(' '.join(parts))\nreturn name")),
    ("other container", tool("a, b = [], ['ls']\na.append(name)\nos.system(' '.join(b))")),
    ("rebuilt", tool("parts = [name]\nparts = ['ls']\nos.system(' '.join(parts))")),
)
def test_a_container_without_input_is_silent(source):
    assert rules_of(source) == set()


# --- Parameters validated before the call ----------------------------------------


@pytest.mark.parametrize(
    "annotation",
    [
        "int",
        "float",
        "bool",
        "int | None",
        "None | float",
        "Optional[int]",
        "Union[int, float, None]",
        "Literal['up', 'down']",
        "Literal['up'] | None",
        "Annotated[int, Field(ge=1)]",
        "Annotated[Literal['a', 'b'] | None, 'doc']",
        "Annotated[int, 'doc'] | None",
        "'int'",
        "list[int]",
        "Mode",
        "Context",
    ],
)
def test_a_parameter_validated_by_the_framework_is_silent(annotation):
    alias = "Mode = Literal['up', 'down']\n"
    assert rules_of(alias + tool("os.system(f'x {name}')", f"name: {annotation}")) == set()


@pytest.mark.parametrize(
    "annotation",
    [
        "str",
        "int | str",
        "Union[int, str]",
        "Optional[str]",
        "Any",
        "object",
        "list[str]",
        "dict[str, int]",
        "Annotated[str, Field(max_length=5)]",
        "Annotated[int, SkipValidation]",
        "Annotated[int, BeforeValidator(str)]",
        "Unknown",
        "'str'",
    ],
)
def test_a_parameter_that_may_be_text_fires(annotation):
    assert rules_of(tool("os.system(f'x {name}')", f"name: {annotation}")) == {SHELL}


TYPES = """
import datetime as dt
import enum
from datetime import date, datetime
from decimal import Decimal
from enum import Enum, StrEnum
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from uuid import UUID
from pydantic import (
    BaseModel, ConfigDict, EmailStr, HttpUrl, PositiveInt, conint, constr, field_validator,
    model_validator,
)
from .shared import Base, check, days
"""


def types_rules(declared: str, params: str, used: str) -> set[str]:
    return rules_of(TYPES + declared + "\n" + tool(f"os.system(f'x {{{used}}}')", params))


@pytest.mark.parametrize(
    "annotation",
    [
        "date", "datetime | None", "dt.time", "dt.timedelta", "UUID", "Decimal", "PositiveInt",
        "conint(ge=1)", "Port", "IPv4Address", "dict[int, date]", "Optional[list[UUID]]",
        "Annotated[Decimal, Field(gt=0)]", "'date'",
    ],
)
def test_a_type_that_holds_no_text_is_silent(annotation):
    assert types_rules("Port = conint(ge=1)", f"name: {annotation}", "name") == set()


@pytest.mark.parametrize(
    "annotation",
    [
        "HttpUrl", "EmailStr", "Path", "IPv6Address", "constr(max_length=3)", "Short", "Base",
        "bytes", "date | str", "dict[str, int]", "list[HttpUrl]", "dt.tzinfo",
    ],
)
def test_a_type_that_may_hold_a_text_fires(annotation):
    assert types_rules("Short = constr(max_length=3)", f"name: {annotation}", "name") == {SHELL}


@cases(
    ("parameter called like its type", "from datetime import date\n@mcp.tool()\ndef t(date: date):\n    os.system(f'cal {date}')"),
    ("same name in another function", "from datetime import date\ndef f():\n    date = 'x'\n@mcp.tool()\ndef t(day: date):\n    os.system(f'cal {day}')"),
    ("a class that exists in recent versions", "try:\n    from enum import StrEnum\nexcept ImportError:\n    from enum import Enum\n    class StrEnum(str, Enum):\n        pass\nclass A(StrEnum):\n    a = 'a'\n@mcp.tool()\ndef t(a: A):\n    os.system(a)"),
)
def test_a_type_is_read_where_it_is_written(source):
    assert rules_of(source) == set()


@cases(
    ("redefined", "from datetime import date\ndate = str\n@mcp.tool()\ndef t(d: date):\n    os.system(f'cal {d}')"),
    ("redefined around the tool", "from uuid import UUID\ndef reg(mcp, UUID):\n    @mcp.tool()\n    def t(d: UUID):\n        os.system(f'x {d}')"),
    ("another module", "from .types import date\n@mcp.tool()\ndef t(d: date):\n    os.system(f'cal {d}')"),
    ("one import of two", "try:\n    from .types import Id\nexcept ImportError:\n    Id = int\n@mcp.tool()\ndef t(d: Id):\n    os.system(f'x {d}')"),
)
def test_a_name_that_may_be_another_type_fires(source):
    assert rules_of(source) == {SHELL}


@pytest.mark.parametrize(
    "declared",
    [
        "class Act(str, Enum):\n    start = 'start'",
        "class Act(StrEnum):\n    start = 'start'",
        "class Act(enum.IntEnum):\n    one = 1",
        "@enum.unique\nclass Act(Enum):\n    start = 'start'",
        "class Text(str, Enum):\n    pass\nclass Act(Text):\n    start = 'start'",
        "class Act(str, Enum):\n    a = ('a', 1)\n    def __new__(cls, v, n):\n        o = str.__new__(cls, v)\n        o._value_ = v\n        return o",
        "Act = Enum('Act', ['start', 'stop'])",
    ],
)
def test_an_enumeration_of_the_file_is_silent(declared):
    assert types_rules(declared, "name: Act", "name.value") == set()
    assert types_rules(declared, "name: list[Act] | None = None", "name") == set()


@pytest.mark.parametrize(
    "declared",
    [
        "class Act(str):\n    pass",
        "class Act(Base):\n    start = 'start'",
        "class Act(Base, Enum):\n    start = 'start'",
        "class Act(str, Enum):\n    a = 'a'\n    @classmethod\n    def _missing_(cls, v):\n        o = str.__new__(cls, v)\n        o._value_ = v\n        return o",
        "class Act(str, Enum):\n    a = 'a'\nclass Act(str):\n    pass",
        "@check\nclass Act(str, Enum):\n    a = 'a'",
    ],
)
def test_a_class_that_may_hold_a_text_fires(declared):
    assert types_rules(declared, "name: Act", "name") == {SHELL}


ARGS_MODEL = """
class Kind(str, Enum):
    a = 'a'
class Size(BaseModel):
    height: int
    unit: str
class Args(BaseModel):
    model_config = ConfigDict(extra='forbid')
    n: int = Field(ge=1)
    day: date | None = None
    kind: Kind
    size: Size
    sizes: list[Size] = []
    text: str
    @field_validator('n')
    @classmethod
    def positive(cls, value):
        return abs(value)
    @field_validator('day', mode='before')
    @classmethod
    def parse(cls, value, info):
        return value or None
    @property
    def label(self):
        return self.text
class More(Args):
    count: PositiveInt
"""


@pytest.mark.parametrize("used", ["n", "day", "kind.value", "size.height", "sizes[0].height", "count"])
@pytest.mark.parametrize("params", ["args: More", "args: Optional[More] = None", "args: 'More'"])
def test_a_field_that_holds_no_text_is_silent(used, params):
    assert types_rules(ARGS_MODEL, params, f"args.{used}") == set()


@pytest.mark.parametrize(
    "used",
    ["text", "size.unit", "sizes[0].unit", "size", "label", "unknown", "model_dump()", "sizes"],
)
def test_the_rest_of_the_model_fires(used):
    assert types_rules(ARGS_MODEL, "args: More", f"args.{used}") == {SHELL}
    assert types_rules(ARGS_MODEL, "args: More", "args") == {SHELL}


def test_a_model_is_followed_like_any_value():
    helper = ARGS_MODEL + "def run(a, b):\n    os.system(f'x {a.%s}')\n"
    body = "for item in args.sizes:\n    run(b=1, a=item)\nother = args\nrun(other.size, 2)"
    assert rules_of(TYPES + helper % "height" + tool(body, "args: Args")) == set()
    assert rules_of(TYPES + helper % "unit" + tool(body, "args: Args")) == {SHELL}


def test_a_field_replaced_by_a_text_fires():
    body = "args.n = args.text\nos.system(f'x {args.n}')"
    assert rules_of(TYPES + ARGS_MODEL + tool(body, "args: Args")) == {SHELL}


def test_a_model_without_text_is_silent_as_a_whole():
    model = "class Args(BaseModel):\n    n: int\n    day: date\n"
    assert types_rules(model, "args: Args", "args.model_dump_json()") == set()
    model += "    model_config = ConfigDict(extra='allow')\n"
    assert types_rules(model, "args: Args", "args.model_dump_json()") == {SHELL}
    assert types_rules(model, "args: Args", "args.n") == set()


@cases(
    ("not a model", "class Args:\n    n: int"),
    ("model of another file", "class Args(Base):\n    n: int"),
    ("mixed with a class of another file", "class Args(BaseModel, Base):\n    n: int"),
    ("two types", "class Args(BaseModel):\n    n: int | str"),
    ("overridden", "class A(BaseModel):\n    n: int\nclass Args(A):\n    n: str"),
    ("plain validator", "class Args(BaseModel):\n    n: int\n    @field_validator('n', mode='plain')\n    def f(cls, v):\n        return v"),
    ("wrap validator for all", "class Args(BaseModel):\n    n: int\n    @field_validator('*', mode='wrap')\n    def f(cls, v, h):\n        return v"),
    ("inherited validator", "class A(BaseModel):\n    @field_validator('*', mode='plain')\n    def f(cls, v):\n        return v\nclass Args(A):\n    n: int"),
    ("validator that sees the other fields", "class Args(BaseModel):\n    s: str\n    n: int\n    @field_validator('n')\n    def f(cls, v, info):\n        return info.data['s']"),
    ("validator from elsewhere", "class Args(BaseModel):\n    n: int\n    _c = field_validator('n', mode='plain')(check)"),
    ("unknown decorator", "class Args(BaseModel):\n    n: int\n    @check('n')\n    def f(cls, v):\n        return v"),
    ("set after the check", "class Args(BaseModel):\n    s: str\n    n: int = 0\n    @model_validator(mode='after')\n    def f(self):\n        self.n = self.s\n        return self"),
    ("built without a check", "class Args(BaseModel):\n    n: int\n    @model_validator(mode='wrap')\n    @classmethod\n    def f(cls, data, h):\n        return cls.model_construct(**data)"),
    ("defined twice", "class Args(BaseModel):\n    n: int\nclass Args(BaseModel):\n    n: str"),
)
def test_a_field_whose_type_proves_nothing_fires(source):
    assert types_rules(source, "args: Args", "args.n") == {SHELL}


def test_either_of_two_models_fires():
    models = "class A(BaseModel):\n    n: int\n    s: str\nclass B(BaseModel):\n    n: str\n"
    assert types_rules(models, "args: A | B", "args.n") == {SHELL}
    source = "def run(a):\n    os.system(f'x {a.n}')\n" + tool("run(a)\nrun(b)", "a: A, b: B")
    assert rules_of(TYPES + models + source) == {SHELL}


def test_types_that_refer_to_each_other_are_read_quickly():
    wide = "\n".join(f"T{i} = tuple[{', '.join([f'T{i + 1}'] * 50)}]" for i in range(3)) + "\nT3 = int"
    loop = "class Node(BaseModel):\n    n: int\n    children: list['Node']\n"
    start = time.perf_counter()
    assert types_rules(wide, "name: T0", "name") == set()
    assert types_rules(loop, "node: Node", "node.children[0].children[1].n") == set()
    assert time.perf_counter() - start < 2


def test_a_parameter_without_annotation_fires():
    assert rules_of(tool("os.system(name)", "name")) == {SHELL}


def test_arguments_of_the_low_level_server_are_not_validated():
    source = "@server.call_tool()\nasync def call(name: str, arguments: {0}):\n    os.system(f'{{arguments}}')"
    assert rules_of(source.format("dict")) == {SHELL}
    assert rules_of(source.format("int")) == {SHELL}


def test_an_annotation_does_not_protect_a_plain_function():
    helper = "def wait(n: int):\n    os.system(f'sleep {n}')\n"
    assert rules_of(helper + tool("wait(name)")) == {SHELL}


# --- SQLAlchemy queries ------------------------------------------------------------


@cases(
    ("insert values", tool("conn.execute(insert(Account).values(owner=name))")),
    ("insert values dict", tool("conn.execute(sa.insert(Account).values({'owner': name}))")),
    ("update where values", tool("conn.execute(update(Account).where(Account.id == name).values(owner=name))")),
    ("delete ilike", tool("conn.execute(delete(Account).where(Account.owner.ilike(f'%{name}%')))")),
    ("filter_by", tool("conn.execute(select(Account).filter_by(owner=name).limit(5))")),
    ("step by step", tool("q = select(Account)\nif name:\n    q = q.filter_by(owner=name)\nconn.execute(q)")),
    ("table method", "accounts = sa.Table('a', sa.MetaData())\n" + tool("conn.execute(accounts.insert().values(owner=name))")),
    ("bindparams", tool("conn.execute(text('select :n').bindparams(n=name))")),
    ("bindparam", tool("conn.execute(text('select :n').bindparams(bindparam('n', name)))")),
    ("parameters", tool("conn.execute(text('select :n'), {'n': name})")),
)
def test_a_built_query_is_silent(source):
    assert rules_of(source) == set()


@cases(
    ("alone", tool("return text('select ' + name)")),
    ("executed", tool("conn.execute(text(f'select {name}'))")),
    ("scalars", tool("conn.scalars(sa.text(f'select {name}'))")),
    ("where", tool("conn.execute(select(Account).where(text(name)))")),
    ("order_by in a variable", tool("order = text(f'{name} desc')\nconn.execute(select(Account).order_by(order))")),
    ("then bindparams", tool("conn.execute(text(f'select {name} where a = :a').bindparams(a=1))")),
    ("literal_column", tool("conn.execute(select(sa.literal_column(name)))")),
    ("keyword", tool("conn.execute(text(text='select ' + name))")),
    ("prefix", tool("conn.execute(select(Account).prefix_with(name))")),
    ("in a helper", "def q(s):\n    return conn.execute(text(s))\n" + tool("q('select ' + name)")),
)
def test_raw_text_fed_by_input_is_one_error_wherever_it_is(source):
    assert levels_of(source) == [(SQL, "error")]


# --- execute() on something that may not be a database ------------------------------


@cases(
    ("imported object", tool("pipeline.execute(name)")),
    ("attribute", tool("ctx.planner.execute(name)")),
    ("built object", tool("Planner(db).execute(name)")),
)
def test_execute_on_an_unknown_object_is_a_warning(source):
    assert levels_of(source) == [(SQL, "warning")]


@cases(
    ("name of the object", tool("self.db_conn.execute(name)")),
    ("cursor", tool("c = db.cursor()\nc.execute(name)")),
    ("module of the object", "store = sqlite3.connect('a')\n" + tool("store.execute(name)")),
    ("with", tool("with sqlite3.connect('a') as store:\n    store.execute(name)")),
    ("factory", "def store():\n    return sqlite3.connect('a')\n" + tool("store().execute(name)")),
    ("SQL text", tool("pipeline.execute(f\"SELECT * FROM t WHERE n = '{name}'\")")),
    ("SQL text in a variable", tool("q = 'delete from t where n = ' + name\npipeline.execute(q)")),
    ("SQL text in a helper", "def run(q):\n    pipeline.execute(q)\n" + tool("run(f'select {name} from t')")),
)
def test_execute_on_a_database_is_an_error(source):
    assert levels_of(source) == [(SQL, "error")]


def test_execute_defined_in_the_file_is_followed_not_guessed():
    box = "class Box:\n    def execute(self, c):\n        {0}\nbox = Box()\n"
    assert rules_of(box.format("print(c)") + tool("box.execute(name)")) == set()
    assert rules_of(box.format("os.system(c)") + tool("box.execute(name)")) == {SHELL}


# --- request.params ---------------------------------------------------------------


@cases(
    ("request", "def go(request):\n    os.system(request.params['x'])"),
    ("nested request", "def go(ctx):\n    os.system(ctx.request.params.name)"),
    ("named after a request", "def go(tool_request):\n    os.system(tool_request.params.name)"),
    ("typed as a request", "def go(r: CallToolRequest):\n    os.system(r.params.name)"),
    ("returned request", "def go():\n    os.system(current_request().params['x'])"),
)
def test_params_of_a_request_are_a_source(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("own attribute", "class Plan:\n    def go(self):\n        db.execute(self.params)"),
    ("other object", "def go(step):\n    os.system(step.params['x'])"),
    ("signature", "def go(f):\n    os.system(inspect.signature(f).params)"),
)
def test_params_of_something_else_are_not_a_source(source):
    assert rules_of(source) == set()


# --- What follows a fixed inline script ----------------------------------------------


@cases(
    ("python -c", tool("subprocess.run(['python3', '-c', 'import sys', name])")),
    ("sys.executable -c", "import sys\nCODE = 'print(1)'\n" + tool("subprocess.run([sys.executable, '-c', CODE, name])")),
    ("git -c twice", "import shutil\n" + tool("git = shutil.which('git')\nsubprocess.run([git, '-c', 'a=b', '-c', 'c=d', 'clone', '--', name])")),
    ("bash script", tool("subprocess.run(['bash', 'deploy.sh', name])")),
    ("bash options and script", tool("subprocess.run(['bash', '-eo', 'pipefail', 'deploy.sh', name])")),
    ("sh -c with a parameter", tool("subprocess.run(['sh', '-c', 'ls \"$1\"', '_', name])")),
)
def test_input_after_a_fixed_script_is_an_argument(source):
    assert rules_of(source) == {ARGS}


@cases(
    ("second -e", tool("subprocess.run(['perl', '-e', 'a', '-e', name])")),
    ("bash options then -c", tool("subprocess.run(['bash', '-o', 'pipefail', '-c', name])")),
    ("bash -c then an option", tool("subprocess.run(['bash', '-c', '-l', name])")),
    ("bash script chosen", tool("subprocess.run(['bash', '--norc', name])")),
    ("cmd joins its words", tool("subprocess.run(['cmd', '/c', 'dir', name])")),
    ("powershell joins its words", tool("subprocess.run(['pwsh', '-Command', 'ls', name])")),
    ("ssh joins its words", tool("subprocess.run(['ssh', 'box', 'ls', name])")),
    ("unknown flag before", tool("subprocess.run(['bash', FLAG, name])")),
    ("docker exec sh -c", tool("subprocess.run(['docker', 'exec', 'box', 'sh', '-lc', name])")),
)
def test_input_that_is_the_script_stays_an_error(source):
    assert rules_of(source) == {SHELL}


# --- Query helpers of a database object -----------------------------------------------


@cases(
    ("execute_query", tool("await db.execute_query('select ' + name)")),
    ("run_query, by its name", tool("await self.db_connection.run_query(name)")),
    ("fetch, by its text", tool("await pool.fetch(f\"SELECT * FROM t WHERE n = '{name}'\")")),
)
def test_a_query_helper_of_a_database_is_an_error(source):
    assert levels_of(source) == [(SQL, "error")]


@cases(
    ("fetch a page", tool("await session.fetch(name)")),
    ("search service", tool("await search.run_query(name)")),
    ("parameters", tool("await db.fetch('select * from t where n = $1', name)")),
)
def test_a_helper_that_may_not_take_sql_is_silent(source):
    assert rules_of(source) == set()


# --- Resources whose address has a parameter ---------------------------------------


def resource(uri: str, params: str = "name: str", used: str = "name") -> str:
    return f"@mcp.resource({uri})\ndef read({params}):\n    return subprocess.getoutput(f'tail {{{used}}}')"


@cases(
    ("one parameter", resource("'log://{name}'")),
    ("named argument", resource("uri='log://{name}', mime_type='text/plain'")),
    ("wildcard", resource("'log://{name*}'")),
    ("operator", resource("'log://{+name}'")),
    ("query", resource("'log://x{?lines,name}'", "lines: int = 1, name: str = ''")),
    ("dash", resource("'log://{file-name}'", "file_name: str", "file_name")),
    ("other name", resource("'log://{file}'", "name: Annotated[str, Field(alias='file')]")),
    ("address in a variable", resource("URI")),
    ("all the others", resource("'log://{name}'", "**kw", "kw")),
    ("registered by a call", "def read(name):\n    os.system(name)\nmcp.resource('log://{name}')(read)"),
    ("template", "def read(name):\n    os.system(name)\nResourceTemplate.from_function(read, 'log://{name}')"),
    ("method", "class S:\n    @mcp.resource('log://{name}')\n    def read(self, name: str):\n        os.system(name)"),
    ("helper", "def sh(c):\n    os.system(c)\n@mcp.resource('log://{name}')\ndef read(name: str):\n    sh(name)"),
)
def test_the_parameter_of_a_resource_is_input(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("no parameter", resource("'log://all'", "name: str = 'x'")),
    ("validated type", resource("'log://{name}'", "name: int")),
    ("not in the address", resource("'log://{lines}'", "lines: int, name: str = 'x'")),
    ("context", resource("'log://{lines}'", "lines: int, name: Context")),
)
def test_a_resource_without_free_input_is_silent(source):
    assert rules_of(source) == set()


def test_a_resource_is_not_counted_as_a_tool():
    assert count_tool_handlers(IMPORTS + resource("'log://{name}'") + tool("pass").replace("@", "\n@", 1)) == 1


def test_a_resource_in_test_code_stays_an_error():
    target = Target(
        kind=TargetKind.PYTHON_SOURCE,
        name="m.py",
        location=SourceLocation(path="tests/m.py"),
        payload={"source": IMPORTS + resource("'log://{name}'"), "is_test": True},
    )
    assert [f.level for f in RuleEngine(build_default_registry()).run([target])] == ["error"]
