"""What an inner function takes from the function around it, and leaves there (ADR-0013)."""

from __future__ import annotations

from test_flow_engine import SHELL, cases, rules_of, tool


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
