"""A field that is not written keeps the value of its object, and loops repeat (ADR-0013)."""

from __future__ import annotations

import pytest
from test_flow_engine import SHELL, _seconds, cases, rules_of, tool

MODEL = """
from contextlib import suppress
from pydantic import BaseModel
class Sub(BaseModel):
    path: str = ""
class Args(BaseModel):
    name: str = ""
    count: int = 1
    sub: Sub = Sub()
"""


def on_args(body: str, sink: str = "os.system(args.name)") -> str:
    """``args`` is an object sent by the caller; ``sink`` runs once ``body`` is over."""
    return MODEL + tool(f"{body}\n{sink}", "args: Args, flag: bool, items: list[int]")


def on_dict(body: str, sink: str = "os.system(args['name'])") -> str:
    return tool(f"{body}\n{sink}", "args: dict, flag: bool, items: list[int]")


@cases(
    ("if", on_args("if flag:\n    args.name = 'a'")),
    ("default value", on_args("if not args.name:\n    args.name = '.'")),
    ("elif", on_args("if flag:\n    args.name = 'a'\nelif items:\n    args.name = 'b'")),
    ("nested if", on_args("if flag:\n    if items:\n        args.name = 'a'")),
    ("handler", on_args("try:\n    check()\n    args.name = 'a'\nexcept OSError:\n    pass")),
    ("suppress", on_args("with suppress(OSError):\n    check()\n    args.name = 'a'")),
    ("for", on_args("for _ in items:\n    args.name = 'a'")),
    ("while", on_args("while check():\n    args.name = 'a'")),
    ("break", on_args("for _ in items:\n    if flag:\n        break\n    args.name = 'a'")),
    ("match", on_args("match flag:\n    case True:\n        args.name = 'a'")),
    ("field of a field", on_args("if flag:\n    args.sub.path = 'a'", "os.system(args.sub.path)")),
    ("object of the field", on_args("if flag:\n    args.sub = Sub()", "os.system(args.sub.path)")),
    ("quoted", on_args("if flag:\n    args.name = shlex.quote(args.name)")),
    ("inner function", on_args("def go():\n    if flag:\n        args.name = 'a'\n    os.system(args.name)\ngo()", "")),
    ("nonlocal", on_args("line = args.name\ndef go():\n    nonlocal line\n    if flag:\n        line = 'a'\n    os.system(line)\ngo()", "")),
    ("dict, if", on_dict("if flag:\n    args['name'] = 'a'")),
    ("dict, update", on_dict("if flag:\n    args.update(name='a')")),
)
def test_a_field_written_on_one_path_keeps_its_value_on_the_other(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("always", on_args("args.name = 'a'\nargs = pick(args)")),
    ("one path", on_args("args.name = 'a'\nif flag:\n    args = pick(args)")),
    ("each path its own way", on_args("if flag:\n    args.name = 'a'\nelse:\n    args = pick(args)")),
    ("loop variable", on_args("job = Args()\njob.name = 'a'\nfor job in pick(args):\n    os.system(job.name)", "")),
    ("comprehension", on_args("job = Args()\njob.name = 'a'\n[os.system(job.name) for job in pick(args)]", "")),
    ("lambda", on_args("job = Args()\njob.name = 'a'\nrun(lambda job=args: os.system(job.name))", "")),
    ("pattern", on_args("job = Args()\njob.name = 'a'\nmatch args:\n    case job:\n        os.system(job.name)", "")),
    ("object of a field", on_args("args.sub.path = 'a'\nargs.sub = pick(args)", "os.system(args.sub.path)")),
    ("finally in a finally", on_args("try:\n    check()\nfinally:\n    try:\n        check()\n        args.name = 'a'\n    finally:\n        args = pick(args)")),
    ("interrupted", on_args("args.name = 'a'\ntry:\n    args = pick(args)\n    args = Args(name='a')\nexcept OSError:\n    pass")),
)
def test_another_object_brings_its_own_fields(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("a key is set", on_dict("args.options['mode'] = 'a'", "os.system(args.options['name'])")),
    ("an element is added", on_dict("args.words.append(args.word)\nargs.words = args.words", "os.system(args.words[0])")),
)
def test_a_container_held_by_a_field_keeps_its_content(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("always written", on_args("args.name = 'a'")),
    ("both paths", on_args("if flag:\n    args.name = 'a'\nelse:\n    args.name = 'b'")),
    ("then always", on_args("if flag:\n    args.name = 'a'\nargs.name = 'b'")),
    ("quoted before", on_args("args.name = shlex.quote(args.name)\nif flag:\n    args.name = 'a'")),
    ("other path returns", on_args("if flag:\n    args.name = 'a'\nelse:\n    return ''")),
    ("both sides of a try", on_args("try:\n    check()\n    args.name = 'a'\nexcept OSError:\n    args.name = 'b'")),
    ("every case", on_args("match flag:\n    case True:\n        args.name = 'a'\n    case _:\n        args.name = 'b'")),
    ("field that holds a number", on_args("if flag:\n    args.count = 2", "os.system(args.count)")),
    ("another field", on_args("if flag:\n    args.name = 'a'", "os.system(args.count)")),
    ("object of the program", on_args("job = Args(name='a')\nif flag:\n    job.name = 'b'", "os.system(job.name)")),
    ("own attribute", on_args("if flag:\n    self.name = 'b'", "os.system(self.name)")),
    ("new object", on_args("if flag:\n    args.name = 'a'\nargs = Args(name='b')")),
    ("name of an inner scope", on_args("args.name = 'a'\nuse([args for args in items], lambda args=flag: args)")),
)
def test_a_field_that_is_safe_on_every_path_is_silent(source):
    assert rules_of(source) == set()


def test_a_field_far_inside_an_object_is_read():
    field = "args" + ".a" * 600
    assert rules_of(on_args(f"if flag:\n    {field} = 'a'", f"os.system({field})")) == {SHELL}


def test_input_written_past_the_followed_fields_is_not_lost():
    fields = "\n".join(f"job.f{i} = 'a'" for i in range(100))
    body = f"job = Args()\n{fields}\njob.last = args.name"
    assert rules_of(on_args(body, "os.system(job.last)")) == {SHELL}


@pytest.mark.parametrize(
    "body",
    [
        pytest.param("if flag:\n    args.f{i} = 'a'", id="one branch each"),
        pytest.param("args.f{i} = 'a'\nargs = pick(args)", id="new object each time"),
    ],
)
def test_many_fields_are_read_quickly(body):
    lines = "\n".join(body.format(i=i) for i in range(3000))
    seconds, found = _seconds(on_args(lines))
    assert found == {SHELL}
    assert seconds < 5


@cases(
    ("for in a for", tool("for _ in range(3):\n    line = 'a'\n    for _ in range(3):\n        os.system(line)\n        line = name")),
    ("while in a for", tool("for _ in range(3):\n    line = 'a'\n    while check(line):\n        os.system(line)\n        line = name")),
    ("three levels", tool("for _ in range(3):\n    for _ in range(3):\n        line = 'a'\n        for _ in range(3):\n            os.system(line)\n            line = name")),
    ("continue", tool("for _ in range(3):\n    line = 'a'\n    for _ in range(3):\n        os.system(line)\n        line = name\n        if check():\n            continue\n        line = 'b'")),
    ("in a finally", tool("for _ in range(3):\n    line = 'a'\n    try:\n        check()\n    finally:\n        for _ in range(3):\n            os.system(line)\n            line = name")),
    ("field", on_args("job = Args()\nfor _ in items:\n    job.name = 'a'\n    for _ in items:\n        os.system(job.name)\n        job.name = args.name", "")),
    ("one step for each turn", tool("a = b = c = d = 'x'\nfor _ in range(9):\n    os.system(a)\n    a = b\n    b = c\n    c = d\n    d = name")),
    ("one step for each inner turn", tool("for _ in range(9):\n    a = b = c = 'x'\n    for _ in range(9):\n        os.system(a)\n        a = b\n        b = c\n        c = name")),
)
def test_what_a_turn_of_a_loop_leaves_reaches_the_next_ones(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("fixed texts", tool("line = name\nfor _ in range(3):\n    line = 'a'\n    for _ in range(3):\n        os.system(line)\n        line = 'b'")),
    ("set again before use", tool("for _ in range(3):\n    for _ in range(3):\n        line = 'a'\n        os.system(line)\n        line = name")),
    ("quoted at each turn", tool("for _ in range(3):\n    line = 'a'\n    for _ in range(3):\n        os.system(line)\n        line = shlex.quote(name)")),
    ("set after the inner loop", tool("for _ in range(3):\n    for _ in range(3):\n        line = name\n    line = 'a'\n    os.system(line)")),
)
def test_safe_loops_in_loops_are_silent(source):
    assert rules_of(source) == set()


def test_an_argument_list_grown_in_nested_loops_stays_a_warning():
    body = "cmd = ['git', 'log']\nfor a in name:\n    for b in a:\n        cmd.append('-n')\n        cmd.append(b)\nsubprocess.run(cmd)"
    assert rules_of(tool(body)) == {"FLOW-argument-injection"}


def test_nested_loops_do_not_multiply_the_work():
    lines = [f"{'    ' * i}for _ in range(3):\n{'    ' * i}    v{i} = v{i + 1}" for i in range(18)]
    body = "\n".join(["v18 = 'x'", *lines, "    " * 18 + "os.system(v15)\n" + "    " * 18 + "v18 = name"])
    seconds, found = _seconds(tool(body))
    assert found == {SHELL}
    assert seconds < 5
