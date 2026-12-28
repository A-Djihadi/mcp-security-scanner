"""Deterministic Python taint/flow analysis built on stdlib ``ast`` (ADR-0009).

A single pure function, :func:`analyze_python`, maps a Python source text to a
list of :class:`TaintFinding` objects. No I/O, no state, no randomness, no new
dependency: the same source text always yields the same findings.

Taxonomy
--------

**Sources** — values an attacker controls (the analysis treats them as tainted):

1. The parameters of an MCP tool handler, i.e. a ``FunctionDef`` /
   ``AsyncFunctionDef`` decorated with ``*.tool`` or ``*.call_tool``
   (``@mcp.tool()``, bare ``@tool``, the low-level ``@server.call_tool()``, ...).
2. An attribute access on ``.params`` (``request.params["x"]``), matching the
   ``request.params`` pattern named in ADR-0009.

**Propagators** — constructs through which taint flows:

* assignment / augmented assignment (``x = tainted``, ``x += tainted``),
* f-strings / ``str.format`` / ``%``-format / ``+`` concatenation,
* ``join`` (and any call whose argument is tainted),
* indexing / attribute access (``tainted[0]``, ``tainted.attr``),
* container literals (``[tainted]``, ``{"k": tainted}``),
* function returns: a call is tainted when one of its arguments is, or when the
  called function reads a source itself. A helper that merely returns its
  parameter does not taint a call made with a constant (ADR-0012),
* any call with a tainted argument (over-approximation: a function is assumed to
  preserve taint — recall over precision).

**Sinks** — where a tainted value is dangerous:

* shell (``FLOW-shell-injection``, error): ``os.system``, ``os.popen``,
  ``subprocess.run``/``call``/``check_call``/``check_output``/``Popen``/
  ``getoutput``/``getstatusoutput`` — first positional argument (the command).
* argument list (``FLOW-argument-injection``, warning): the same ``subprocess``
  calls when it is certain that no shell starts and that the input does not pick
  the program: ``["git", "clone", tainted]``. Any doubt stays a shell error.
* SQL (``FLOW-sql-injection``, error): a ``.execute``/``.executemany`` method
  call — first positional argument (the query). A parameterized call
  ``execute(query, params)`` keeps the tainted value out of the query and does
  not fire.
* code eval (``FLOW-code-eval``, warning): ``eval``/``exec``/``compile`` —
  first positional argument.

**Sanitizers** — a documented, versioned list of escaping functions. A tainted
value passed through one of these is considered clean; any other sanitizer is
treated as absent (favor recall over precision, per ADR-0009).

This is a conservative analysis: it reports *possible* taint. See ADR-0009 for
the accepted false-positive trade-off.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from itertools import product

from .argv import Arg, Argv, runs_tainted_code

# --- Taxonomy tables ---------------------------------------------------------

#: Decorators that register an MCP tool handler, matched by their last name.
_TOOL_DECORATORS = frozenset({"tool", "call_tool"})

#: Shell sinks, matched by the fully-qualified callable name once imports are
#: resolved (``from subprocess import run as r``, ``import os as o``).
_SHELL_SINKS = frozenset(
    {
        "os.system",
        "os.popen",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
    }
)

#: Shell sinks that take an argument list and start no shell by default.
_ARGV_SINKS = frozenset(
    {
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
    }
)

#: ``shell`` is the ninth positional parameter of ``subprocess.Popen``.
_SHELL_POSITION = 8

#: A tainted value about which nothing else is known.
_UNKNOWN: Argv = (Arg(None, True),)

#: Bounds on the argument lists tracked for one variable. Beyond them the value
#: is unknown, so hostile code cannot make the analysis explode.
_MAX_ARGVS = 16
_MAX_ARGS = 256

#: Code-eval sinks: builtins, so matched by bare name.
_CODE_EVAL_SINKS = frozenset({"eval", "exec", "compile"})

#: SQL sinks, matched by method name (any ``.execute``/``.executemany``).
_SQL_SINKS = frozenset({"execute", "executemany"})

#: Documented, versioned sanitizer list (fully-qualified names). Unrecognized
#: sanitizers are treated as absent — recall over precision.
SANITIZERS = frozenset(
    {
        "shlex.quote",
        "html.escape",
        "markupsafe.escape",
        "sqlalchemy.sql.literal",
        "psycopg2.sql.Literal",
    }
)

_MESSAGES = {
    "FLOW-shell-injection": 'possibly tainted value reaches shell sink "{sink}"',
    "FLOW-argument-injection": (
        'possibly tainted value is an argument of a fixed program started by "{sink}" '
        "without a shell: not a shell injection, but the program may read it as an option"
    ),
    "FLOW-sql-injection": 'possibly tainted value reaches SQL sink "{sink}"',
    "FLOW-code-eval": 'possibly tainted value reaches code-eval sink "{sink}"',
}

_PROGRAM_MESSAGE = 'possibly tainted value may choose the program or the code run by "{sink}"'


@dataclass(frozen=True)
class TaintFinding:
    """An internal result: a tainted value reaching a sink at a source location."""

    rule_id: str
    message: str
    line: int
    column: int  # 1-based
    end_line: int
    end_column: int  # 1-based
    snippet: str | None
    in_tool: bool = False  # found in the body of an MCP tool handler


# --- Helpers -----------------------------------------------------------------


def _dotted_name(node: ast.AST) -> str | None:
    """Resolve a callable to its dotted name (``subprocess.run``, ``eval``)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        if base is None:
            return f"?.{node.attr}"  # method of an expression: ``make().run``
        return f"{base}.{node.attr}"
    return None


def _param_names(func: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    args = func.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if args.vararg is not None:
        names.append(args.vararg.arg)
    names.extend(a.arg for a in args.kwonlyargs)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return names


def _decorator_name(dec: ast.expr) -> str | None:
    node = dec
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _is_tool_handler(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return any(_decorator_name(dec) in _TOOL_DECORATORS for dec in func.decorator_list)


def count_tool_handlers(tree: ast.Module) -> int:
    """Number of MCP tool handlers the analysis recognizes."""
    return sum(_is_tool_handler(func) for func in _collect_functions(tree))


def _captured_names(pattern: ast.pattern) -> list[str]:
    """Names bound by a ``case`` pattern: ``{"host": h, **rest}``, ``[first, *others]``."""
    names = []
    for node in ast.walk(pattern):
        if isinstance(node, (ast.MatchAs, ast.MatchStar)):
            names.append(node.name)
        elif isinstance(node, ast.MatchMapping):
            names.append(node.rest)
    return [name for name in names if name is not None]


def _may_use_shell(call: ast.Call) -> bool:
    """False only when it is certain that no shell starts."""
    if len(call.args) > _SHELL_POSITION or any(isinstance(a, ast.Starred) for a in call.args):
        return True
    for keyword in call.keywords:
        if keyword.arg is None or keyword.arg == "executable":
            return True  # **options may hide shell=True; executable replaces argv[0]
        if keyword.arg == "shell" and not (
            isinstance(keyword.value, ast.Constant) and not keyword.value.value
        ):
            return True
    return False


def _collect_functions(tree: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Every function, including methods and functions sharing a name."""
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


class _Names:
    """What the names of one module refer to, from its import statements."""

    def __init__(self, tree: ast.Module, defined: set[str]) -> None:
        self._defined = defined
        self._imports: dict[str, set[str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self._add(alias.asname or top, alias.name if alias.asname else top)
            elif isinstance(node, ast.ImportFrom):
                module = "." * node.level + (node.module or "")
                for alias in node.names:
                    if alias.name == "*":
                        for known in _SHELL_SINKS | SANITIZERS:
                            if known.rpartition(".")[0] == module:
                                self._add(known.rpartition(".")[2], known)
                    else:
                        self._add(alias.asname or alias.name, f"{module}.{alias.name}")

    def _add(self, name: str, target: str) -> None:
        self._imports.setdefault(name, set()).add(target)

    def _resolve(self, dotted: str) -> set[str]:
        head, dot, rest = dotted.partition(".")
        return {
            (target + dot + rest).removeprefix("builtins.")
            for target in self._imports.get(head, {head})
        }

    def sink(self, dotted: str, sinks: frozenset[str]) -> str | None:
        """The sink ``dotted`` may be. One possible meaning is enough."""
        return min(self._resolve(dotted) & sinks, default=None)

    def is_sanitizer(self, dotted: str) -> bool:
        """True only when ``dotted`` can be nothing but a known sanitizer."""
        return dotted.partition(".")[0] not in self._defined and (
            self._resolve(dotted) <= SANITIZERS
        )


# --- Taint propagation -------------------------------------------------------


class _TaintAnalyzer:
    """Walks one function/module body, tracking tainted names and sink hits."""

    def __init__(self, returns_taint: frozenset[str], names: _Names) -> None:
        self.returns_taint = returns_taint
        self.names = names
        self.tainted: set[str] = set()
        self.findings: list[TaintFinding] = []
        self.lines: list[str] = []
        self.return_tainted = False
        self.in_tool = False
        #: Argument lists each variable may hold, over every assignment seen.
        self.argvs: dict[str, frozenset[Argv]] = {}
        # Verdicts for the current statement: an argument list is looked at twice
        # (taint, then shape), and nested calls would double the work each time.
        self._seen: dict[int, bool] = {}

    # expression taint ------------------------------------------------------

    def _taint_expr(self, node: ast.AST | None) -> bool:
        if node is None:
            return False
        if id(node) not in self._seen:
            self._seen[id(node)] = self._compute_taint(node)
        return self._seen[id(node)]

    def _compute_taint(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Attribute):
            if node.attr == "params":
                return True  # source: X.params (request.params)
            return self._taint_expr(node.value)
        if isinstance(node, ast.Subscript):
            return self._taint_expr(node.value)
        if isinstance(node, (ast.Starred, ast.Await)):
            return self._taint_expr(node.value)
        if isinstance(node, ast.BinOp):
            return self._taint_expr(node.left) or self._taint_expr(node.right)
        if isinstance(node, ast.BoolOp):
            return any(self._taint_expr(v) for v in node.values)
        if isinstance(node, ast.IfExp):
            return self._taint_expr(node.body) or self._taint_expr(node.orelse)
        if isinstance(node, ast.NamedExpr):
            return self._taint_expr(node.value)
        if isinstance(node, ast.UnaryOp):
            return self._taint_expr(node.operand)
        if isinstance(node, ast.JoinedStr):
            return any(self._taint_expr(v) for v in node.values)
        if isinstance(node, ast.FormattedValue):
            return self._taint_expr(node.value)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self._taint_expr(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return any(
                self._taint_expr(k) or self._taint_expr(v)
                for k, v in zip(node.keys, node.values)
            )
        if isinstance(node, ast.Compare):
            return False  # comparisons yield booleans; not a string injection
        if isinstance(node, ast.Lambda):
            return self._taint_expr(node.body)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._taint_expr(node.elt)
        if isinstance(node, ast.DictComp):
            return self._taint_expr(node.key) or self._taint_expr(node.value)
        if isinstance(node, ast.Call):
            return self._taint_call(node)
        return False

    def _taint_call(self, node: ast.Call) -> bool:
        dotted = _dotted_name(node.func)
        arg_taints = [self._taint_expr(a) for a in node.args]
        kw_taints = [self._taint_expr(k.value) for k in node.keywords]
        callee_tainted = self._taint_expr(node.func)

        if dotted is not None and self.names.is_sanitizer(dotted):
            return False  # sanitized: result is clean

        self._check_sink(node, arg_taints)

        if any(arg_taints) or any(kw_taints) or callee_tainted:
            return True
        return dotted is not None and dotted in self.returns_taint

    def _check_sink(self, node: ast.Call, arg_taints: list[bool]) -> None:
        dotted = _dotted_name(node.func)
        if dotted is None:
            return
        if sink := self.names.sink(dotted, _CODE_EVAL_SINKS):
            if arg_taints and arg_taints[0]:
                self._record("FLOW-code-eval", sink, node)
            return
        if sink := self.names.sink(dotted, _SHELL_SINKS):
            if arg_taints and arg_taints[0]:
                self._record_command(node, sink)
            return
        if (isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_SINKS
                and arg_taints and arg_taints[0]):
            self._record("FLOW-sql-injection", node.func.attr, node)

    def _record_command(self, node: ast.Call, dotted: str) -> None:
        """A tainted command: shell, program chosen by the input, or mere argument."""
        if dotted not in _ARGV_SINKS or _may_use_shell(node):
            self._record("FLOW-shell-injection", dotted, node)
        elif any(runs_tainted_code(a) for a in self._argvs_of(node.args[0]) or {_UNKNOWN}):
            self._record("FLOW-shell-injection", dotted, node, _PROGRAM_MESSAGE)
        else:
            self._record("FLOW-argument-injection", dotted, node)

    def _record(
        self, rule_id: str, sink_name: str, node: ast.AST, message: str | None = None
    ) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        end_line = getattr(node, "end_lineno", line)
        end_col = getattr(node, "end_col_offset", getattr(node, "col_offset", 0)) + 1
        snippet = self.lines[line - 1].rstrip("\n") if 0 < line <= len(self.lines) else None
        self.findings.append(
            TaintFinding(
                rule_id=rule_id,
                message=(message or _MESSAGES[rule_id]).format(sink=sink_name),
                line=line,
                column=col,
                end_line=end_line,
                end_column=end_col,
                snippet=snippet,
                in_tool=self.in_tool,
            )
        )

    # argument lists --------------------------------------------------------

    def _argvs_of(self, node: ast.expr) -> frozenset[Argv] | None:
        """The argument lists ``node`` may evaluate to; None if it is not a list."""
        if isinstance(node, ast.Name):
            return self.argvs.get(node.id)
        if isinstance(node, (ast.List, ast.Tuple)):
            return self._concat([self._element(elt) for elt in node.elts])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            sides = [self._argvs_of(node.left), self._argvs_of(node.right)]
            if sides == [None, None]:
                return None
            return self._concat(
                [
                    known if known is not None else frozenset({(Arg(None, self._taint_expr(side)),)})
                    for known, side in zip(sides, (node.left, node.right))
                ]
            )
        if isinstance(node, ast.IfExp):
            body, orelse = self._argvs_of(node.body), self._argvs_of(node.orelse)
            if body is None or orelse is None:
                return None
            return body | orelse
        return None

    def _element(self, elt: ast.expr) -> frozenset[Argv]:
        if isinstance(elt, ast.Starred):
            spread = self._argvs_of(elt.value)
            if spread is not None:
                return spread
        text = elt.value if isinstance(elt, ast.Constant) and isinstance(elt.value, str) else None
        return frozenset({(Arg(text, self._taint_expr(elt)),)})

    @staticmethod
    def _concat(parts: list[frozenset[Argv]]) -> frozenset[Argv]:
        total: frozenset[Argv] = frozenset({()})
        for part in parts:
            total = frozenset(left + right for left, right in product(total, part))
            if len(total) > _MAX_ARGVS or any(len(argv) > _MAX_ARGS for argv in total):
                return frozenset({_UNKNOWN})
        return total

    def _remember(self, name: str, argvs: frozenset[Argv] | None) -> None:
        """Add what ``name`` may hold. Earlier values stay: a branch may keep them."""
        before = self.argvs.get(name)
        if before is None:
            before = frozenset({_UNKNOWN}) if name in self.tainted else frozenset()
        merged = before | (argvs if argvs is not None else {_UNKNOWN})
        self.argvs[name] = merged if len(merged) <= _MAX_ARGVS else frozenset({_UNKNOWN})

    def _track_mutation(self, call: ast.expr) -> None:
        """``cmd.append(x)`` extends the known list; other methods make it unknown."""
        if not (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in self.argvs
        ):
            return
        name, method = call.func.value.id, call.func.attr
        if method == "append" and len(call.args) == 1:
            self._remember(name, self._concat([self.argvs[name], self._element(call.args[0])]))
        elif method == "extend" and len(call.args) == 1:
            self._extend(name, call.args[0])
        else:
            self._remember(name, None)

    def _extend(self, name: str, value: ast.expr) -> None:
        added = self._argvs_of(value)
        if added is None:
            added = frozenset({(Arg(None, self._taint_expr(value)),)})
        self._remember(name, self._concat([self.argvs[name], added]))

    # statements ------------------------------------------------------------

    def visit_body(self, body: list[ast.stmt]) -> None:
        for stmt in body:
            self._visit_stmt(stmt)

    def _visit_stmt(self, stmt: ast.stmt) -> None:
        self._seen.clear()
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return  # analyzed separately (or out of scope)

        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                self._assign(target, stmt.value)
            return

        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                self._assign(stmt.target, stmt.value)
            return

        if isinstance(stmt, ast.AugAssign):
            tainted = self._taint_expr(stmt.value)
            if isinstance(stmt.target, ast.Name) and stmt.target.id in self.argvs:
                self._extend(stmt.target.id, stmt.value)
                if tainted:
                    self.tainted.add(stmt.target.id)
            elif tainted:
                self._assign_target(stmt.target)
            return

        if isinstance(stmt, ast.Expr):
            self._taint_expr(stmt.value)
            self._track_mutation(stmt.value)
            return

        if isinstance(stmt, ast.Return):
            if stmt.value is not None and self._taint_expr(stmt.value):
                self.return_tainted = True
            return

        if isinstance(stmt, ast.If):
            self._taint_expr(stmt.test)
            self.visit_body(stmt.body)
            self.visit_body(stmt.orelse)
            return

        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            if self._taint_expr(stmt.iter):
                self._assign_target(stmt.target)
            self.visit_body(stmt.body)
            self.visit_body(stmt.orelse)
            return

        if isinstance(stmt, ast.While):
            self._taint_expr(stmt.test)
            self.visit_body(stmt.body)
            self.visit_body(stmt.orelse)
            return

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                if (item.context_expr is not None and self._taint_expr(item.context_expr)
                        and item.optional_vars is not None):
                    self._assign_target(item.optional_vars)
            self.visit_body(stmt.body)
            return

        if isinstance(stmt, ast.Try):
            self.visit_body(stmt.body)
            for handler in stmt.handlers:
                self.visit_body(handler.body)
            self.visit_body(stmt.orelse)
            self.visit_body(stmt.finalbody)
            return

        if isinstance(stmt, ast.Match):
            tainted = self._taint_expr(stmt.subject)
            for case in stmt.cases:
                if tainted:
                    for name in _captured_names(case.pattern):
                        self._remember(name, None)
                        self.tainted.add(name)
                self._taint_expr(case.guard)
                self.visit_body(case.body)
            return

        if isinstance(stmt, ast.Assert):
            self._taint_expr(stmt.test)
            return

        # Import/ImportFrom/Pass/Global/Nonlocal/Delete/Raise/Break/Continue/
        # TypeAlias and anything else: no taint effect.

    def _assign(self, target: ast.expr, value: ast.expr) -> None:
        tainted = self._taint_expr(value)
        argvs = self._argvs_of(value)
        if isinstance(target, ast.Name) and argvs is not None:
            self._remember(target.id, argvs)
            if tainted:
                self.tainted.add(target.id)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            if target.value.id in self.argvs:  # cmd[0] = ...
                self._remember(target.value.id, None)
        elif tainted:
            self._assign_target(target)

    def _assign_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self._remember(target.id, None)
            self.tainted.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_target(elt)


# --- Returns taint (fixed point) --------------------------------------------


def _compute_returns_taint(
    funcs: list[ast.FunctionDef | ast.AsyncFunctionDef], names: _Names
) -> frozenset[str]:
    """Names of functions that return taint whatever they are called with.

    Parameters start clean: a function that only passes its parameter through is
    tainted by its argument, which ``_taint_call`` checks at each call (ADR-0012).
    """
    returns: set[str] = set()
    changed = True
    while changed:
        changed = False
        for func in funcs:
            if func.name in returns:
                continue
            analyzer = _TaintAnalyzer(frozenset(returns), names)
            analyzer.visit_body(func.body)
            if analyzer.return_tainted:
                returns.add(func.name)
                changed = True
    return frozenset(returns)


# --- Public API --------------------------------------------------------------


def analyze_python(source: str) -> list[TaintFinding]:
    """Analyze Python source text and return sink findings (possibly tainted)."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []

    lines = source.splitlines()
    funcs = _collect_functions(tree)
    names = _Names(tree, {func.name for func in funcs})
    returns_taint = _compute_returns_taint(funcs, names)

    findings: list[TaintFinding] = []

    module_analyzer = _TaintAnalyzer(returns_taint, names)
    module_analyzer.lines = lines
    module_analyzer.visit_body(tree.body)
    findings.extend(module_analyzer.findings)

    for func in funcs:
        analyzer = _TaintAnalyzer(returns_taint, names)
        analyzer.lines = lines
        params = set(_param_names(func))
        # Module-level lists (``BASE = ["bash", "-c"]``) are visible in functions.
        analyzer.argvs = {k: v for k, v in module_analyzer.argvs.items() if k not in params}
        if _is_tool_handler(func):
            analyzer.tainted = params
            analyzer.in_tool = True
        analyzer.visit_body(func.body)
        findings.extend(analyzer.findings)

    return findings
