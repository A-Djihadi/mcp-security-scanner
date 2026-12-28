"""A block can stop at any statement: what runs next may see any value (ADR-0013)."""

from __future__ import annotations

import pytest
from test_flow_engine import SHELL, _seconds, cases, rules_of, tool

SUPPRESS = "import contextlib\nfrom contextlib import suppress\nfrom contextlib import suppress as ignore\n"
RUN = "\nos.system(line)"


def after(body: str) -> str:
    """The value of ``line`` once ``body`` is over reaches a shell."""
    return SUPPRESS + tool("line = 'true'\n" + body + RUN)


@cases(
    ("after the statement", after("try:\n    line = name\n    check()\n    line = 'true'\nexcept OSError:\n    pass")),
    ("in the handler", tool("try:\n    line = name\n    check()\n    line = 'true'\nexcept OSError:\n    os.system(line)")),
    ("second handler", tool("try:\n    line = name\n    check()\n    line = 'true'\nexcept KeyError:\n    line = 'false'\nexcept OSError:\n    os.system(line)")),
    ("except*", tool("try:\n    line = name\n    check()\n    line = 'true'\nexcept* OSError:\n    os.system(line)")),
    ("branch", after("try:\n    if check():\n        line = name\n        check()\n    line = 'true'\nexcept OSError:\n    pass")),
    ("loop", after("try:\n    for _ in range(3):\n        line = name\n        check()\n        line = 'true'\nexcept OSError:\n    pass")),
    ("walrus in a comprehension", after("try:\n    check([(line := name) for _ in range(3)])\n    line = 'true'\nexcept OSError:\n    pass")),
    ("list that was emptied", tool("cmd = []\ntry:\n    cmd.append(name)\n    check()\n    cmd = []\nexcept OSError:\n    os.system(' '.join(cmd))")),
    ("inner try", after("try:\n    try:\n        line = name\n        check()\n        line = 'true'\n    except KeyError:\n        line = 'false'\nexcept OSError:\n    pass")),
    ("inner else", after("try:\n    try:\n        check()\n    except KeyError:\n        pass\n    else:\n        line = name\n        check()\n        line = 'true'\nexcept OSError:\n    pass")),
    ("inner handler", after("try:\n    try:\n        check()\n    except KeyError:\n        line = name\n        check()\n        line = 'true'\nexcept OSError:\n    pass")),
    ("inner finally", after("try:\n    try:\n        check()\n    finally:\n        line = name\n        check()\n        line = 'true'\nexcept OSError:\n    pass")),
    ("ordinary with", after("try:\n    with lock:\n        line = name\n        check()\n        line = 'true'\nexcept OSError:\n    pass")),
)
def test_a_handler_may_see_any_value_of_the_body(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("uncaught", tool("try:\n    line = name\n    check()\n    line = 'true'\nfinally:\n    os.system(line)")),
    ("return", tool("line = 'true'\ntry:\n    if check():\n        line = name\n        return ''\nfinally:\n    os.system(line)")),
    ("handler raises", tool("try:\n    line = name\n    check()\n    line = 'true'\nexcept KeyError:\n    raise\nfinally:\n    os.system(line)")),
    ("value of the handler", tool("line = 'true'\ntry:\n    check()\nexcept KeyError:\n    line = name\n    raise\nfinally:\n    os.system(line)")),
    ("value of the else", tool("line = 'true'\ntry:\n    check()\nexcept KeyError:\n    pass\nelse:\n    line = name\n    check()\n    line = 'true'\nfinally:\n    os.system(line)")),
    ("finally in a finally", tool("try:\n    check()\nfinally:\n    try:\n        line = name\n        check()\n        line = 'true'\n    finally:\n        os.system(line)")),
    ("set by the finally", after("try:\n    check()\nfinally:\n    line = name")),
    ("set by a finally in a finally", after("try:\n    check()\nfinally:\n    try:\n        check()\n    finally:\n        line = name")),
    ("break through it", after("for _ in range(3):\n    try:\n        break\n    finally:\n        line = name")),
    ("continue through it", after("for _ in range(3):\n    try:\n        continue\n    finally:\n        line = name")),
)
def test_a_finally_runs_however_the_block_stopped(source):
    assert rules_of(source) == {SHELL}


@cases(
    ("module", after("with contextlib.suppress(OSError):\n    line = name\n    check()\n    line = 'true'")),
    ("name", after("with suppress(OSError):\n    line = name\n    check()\n    line = 'true'")),
    ("alias", after("with ignore(OSError):\n    line = name\n    check()\n    line = 'true'")),
    ("second item", after("with lock, suppress(OSError):\n    line = name\n    check()\n    line = 'true'")),
    ("value from before", SUPPRESS + tool("line = name\nwith suppress(OSError):\n    check()\n    line = 'true'" + RUN)),
    ("body that returns", SUPPRESS + tool("line = name\nwith suppress(OSError):\n    line = 'true'\n    return check()" + RUN)),
    ("only way out of a branch", after("if check():\n    with suppress(OSError):\n        line = name\n        return check()")),
)
def test_what_follows_suppress_may_see_any_value(source):
    assert rules_of(source) == {SHELL}


QUOTED = "line = name\n    line = shlex.quote(line)\n"


@cases(
    ("handler returns", after(f"try:\n    {QUOTED}except TypeError:\n    return ''")),
    ("handler sets its own value", after("try:\n    line = name\n    check()\n    line = 'true'\nexcept OSError:\n    line = 'false'")),
    ("finally closes", after(f"try:\n    {QUOTED}finally:\n    close()")),
    ("handler raises, finally closes", after(f"try:\n    {QUOTED}except TypeError:\n    raise\nfinally:\n    close()")),
    ("finally adds to the value", after(f"try:\n    {QUOTED}finally:\n    line = 'nice ' + line")),
    ("finally sets its own value", tool("try:\n    line = name\n    check()\nfinally:\n    line = 'true'\n    os.system(line)")),
    ("finally in a finally", after("try:\n    check()\nfinally:\n    try:\n        line = name\n        line = shlex.quote(line)\n    finally:\n        close()")),
    ("break, finally closes", after("for _ in range(3):\n    try:\n        line = name\n        line = shlex.quote(line)\n        break\n    finally:\n        close()")),
    ("else", tool("try:\n    line = name\n    check()\n    line = 'true'\nexcept OSError:\n    return ''\nelse:\n    os.system(line)")),
    ("raised by the else", tool("line = 'true'\ntry:\n    check()\nexcept OSError:\n    os.system(line)\nelse:\n    line = name\n    check()")),
    ("ordinary with", after(f"with open('x') as fh:\n    {QUOTED}")),
    ("suppress of something else", after(f"with log.suppress(OSError):\n    {QUOTED}")),
    ("suppress, set after", SUPPRESS + tool("with suppress(OSError):\n    line = name\n    check()\nline = 'true'" + RUN)),
    ("variable of a comprehension", after("try:\n    check([line for line in name])\nexcept OSError:\n    pass")),
    ("parameter of a lambda", after("try:\n    check(lambda line=name: line)\nexcept OSError:\n    pass")),
)
def test_safe_code_around_an_interrupted_block_is_silent(source):
    assert rules_of(source) == set()


def _in_bodies(count: int) -> str:
    lines = [f"{'    ' * i}try:\n{'    ' * i}    v{i} = name" for i in range(count)]
    lines.append("    " * count + "os.system(v0)")
    lines += [f"{'    ' * i}finally:\n{'    ' * i}    v{i} = 'x'" for i in reversed(range(count))]
    return "\n".join(lines)


def _in_finally_blocks(count: int) -> str:
    lines = [f"{'    ' * i}try:\n{'    ' * i}    v{i} = name\n{'    ' * i}finally:" for i in range(count)]
    return "\n".join([*lines, "    " * count + "os.system(v0)"])


@pytest.mark.parametrize("nested", [_in_bodies, _in_finally_blocks])
def test_nested_finally_blocks_do_not_double_the_work(nested):
    seconds, found = _seconds(tool(nested(60)))
    assert found == {SHELL}
    assert seconds < 5
