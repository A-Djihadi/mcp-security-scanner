"""What an inner function takes from the function around it, and leaves there (ADR-0013)."""

from __future__ import annotations

from test_fields_and_loops import MODEL
from test_flow_engine import SHELL, _seconds, cases, rules_of, tool


@cases(
    ("default value", tool("def inner(p, q=name):\n    return q + p\nos.system(inner('x'))")),
    ("keyword only", tool("def inner(p, *, q=name):\n    return q + p\nos.system(inner('x'))")),
    ("value at the definition", tool("line = name\ndef inner(q=line):\n    return q\nline = 'a'\nos.system(inner())")),
    ("two levels", tool("def outer():\n    def inner(q=name):\n        return q\n    return inner()\nos.system(outer())")),
    ("field", tool("def inner(q=args):\n    return q.name\nos.system(inner())", "args: Args")),
)
def test_a_default_value_is_input_of_the_function_around(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("fixed text", tool("def inner(p, q='a'):\n    return q + p\nos.system(inner('x'))")),
    ("number", tool("def inner(p, *, q=len(name)):\n    return p * q\nos.system(inner('x'))")),
    ("quoted", tool("def inner(q=shlex.quote(name)):\n    return q\nos.system(inner())")),
)
def test_a_safe_default_value_is_silent(source):
    assert rules_of(source) == set()


def leaves(body: str, call: str = "inner(name)", start: str = "line = 'a'") -> str:
    """``inner`` is given the input, then ``line`` reaches a shell in the function around."""
    inner = "\n".join("    " + text for text in body.split("\n"))
    return tool(f"{start}\ndef inner(p):\n    nonlocal line\n{inner}\n{call}\nos.system(line)")


@cases(
    ("assignment", leaves("line = p")),
    ("added", leaves("line += p")),
    ("one path", leaves("if check():\n    line = p")),
    ("before an exception", leaves("line = p\ncheck()\nline = 'b'", "try:\n    inner(name)\nexcept OSError:\n    pass")),
    ("before a return", leaves("if check():\n    line = p\n    return\nline = 'b'")),
    ("read from around", leaves("line = name", "inner('x')")),
    ("no value before", leaves("line = p", "inner(name)\nif check():\n    line = 'b'", "")),
    ("called in a branch", leaves("line = p", "if check():\n    inner(name)")),
    ("called in a loop", leaves("line = p", "for _ in range(3):\n    os.system(line)\n    line = 'b'\n    inner(name)\nline = 'c'")),
    ("one step for each turn", tool("a = b = c = 'x'\ndef inner(p):\n    nonlocal a, b, c\n    a = b\n    b = c\n    c = p\nfor _ in range(9):\n    inner(name)\nos.system(a)")),
    ("two levels, declared once", tool("line = 'a'\ndef outer(p):\n    def inner(q):\n        nonlocal line\n        line = q\n    inner(p)\nouter(name)\nos.system(line)")),
    ("two levels, declared twice", tool("line = 'a'\ndef outer(p):\n    nonlocal line\n    def inner(q):\n        nonlocal line\n        line = q\n    line = 'b'\n    inner(p)\nouter(name)\nos.system(line)")),
    ("read by another inner function", tool("line = 'a'\ndef inner(p):\n    nonlocal line\n    line = p\ndef other():\n    os.system(line)\ninner(name)\nother()")),
    ("parameter of the tool", tool("def inner(p):\n    nonlocal mode\n    mode = p\ninner(name)\nos.system(mode)", "name: str, mode: int")),
    ("another object", tool("job = Args()\njob.name = 'a'\ndef inner(p):\n    nonlocal job\n    job = p\ninner(args)\nos.system(job.name)", "args: Args")),
    ("field", tool("job = Args()\ndef inner(p):\n    nonlocal job\n    job = Args()\n    job.name = p\ninner(name)\nos.system(job.name)")),
)
def test_what_an_inner_function_writes_counts_for_the_function_around(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("fixed text", leaves("line = 'b'")),
    ("number", leaves("line = len(p)", start="line = 0")),
    ("counter", leaves("line += 1", start="line = 0")),
    ("quoted", leaves("line = shlex.quote(p)")),
    ("given a fixed text", leaves("line = p", "inner('b')")),
    ("another variable", leaves("line = 'b'\nmode = p")),
    ("not declared", tool("line = 'a'\ndef inner(p):\n    line = p\ninner(name)\nos.system(line)")),
    ("field of the input kept", tool("def inner():\n    nonlocal args\n    args.name = 'a'\nos.system(args.count)", "args: Args")),
)
def test_a_safe_value_left_by_an_inner_function_is_silent(source):
    assert rules_of(MODEL + source) == set()


def test_a_field_written_by_an_inner_function_does_not_hide_the_input():
    body = "def inner():\n    nonlocal args\n    args.name = 'a'\nos.system(args.name)"
    assert rules_of(MODEL + tool(body, "args: Args")) == {SHELL}


def test_an_argument_list_left_by_an_inner_function_stays_a_warning():
    body = "cmd = []\ndef inner(p):\n    nonlocal cmd\n    cmd = ['git', 'log', p]\ninner(name)\nsubprocess.run(cmd)"
    assert rules_of(tool(body)) == {"FLOW-argument-injection"}


def test_many_inner_functions_that_write_around_are_read_quickly():
    lines = [f"def f{i}():\n    nonlocal v{i}\n    v{i} = v{i + 1}\nf{i}()" for i in range(100)]
    names = " = ".join(f"v{i}" for i in range(100))
    seconds, found = _seconds(tool("\n".join([f"{names} = 'x'", "v100 = name", *lines, "os.system(v0)"])))
    assert found == {SHELL}
    assert seconds < 5
