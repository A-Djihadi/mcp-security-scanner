"""Deterministic Python taint/flow analysis built on stdlib ``ast`` (ADR-0009).

A single pure function, :func:`analyze_python`, maps a Python source text to a
list of :class:`TaintFinding` objects. No I/O, no randomness, no new dependency:
the same source text always yields the same findings.

Taxonomy
--------

**Sources**, the values an attacker controls:

1. The parameters of an MCP tool handler: a function decorated with ``*.tool`` or
   ``*.call_tool``, or registered by a call (``mcp.add_tool(f)``, ``mcp.tool()(f)``).
   A parameter whose type, checked by FastMCP, cannot hold a free text is not one
   (``types.py``).
2. The parameters found in the address of an MCP resource (``log://{name}``), unless
   their type is checked likewise.
3. The ``.params`` of a request (``request.params["x"]``), ADR-0009.

**Propagators** (``walker.py``): every expression passes on the taint of its parts,
except booleans. Assignments and containers (``append``, ``d[k] = x``) keep it. A
call is tainted by its arguments, or by a function of the file that reads a source
itself (ADR-0012). An argument given to a function of the same file taints its
parameter there (ADR-0013).

**Sinks** (``names.py``), where a tainted value is dangerous:

* shell (``FLOW-shell-injection``, error): the input reaches a shell, or picks the
  program or the code that runs.
* argument list (``FLOW-argument-injection``, warning): it is certain that no shell
  starts and that the input does not pick the program.
* SQL (``FLOW-sql-injection``, error): the text of a query. A warning when nothing
  shows that the object whose ``execute`` is called is a database.
* code eval (``FLOW-code-eval``, warning): ``eval``/``exec``/``compile``.

**Protections** (``names.py``): a documented list, each valid against its own danger.

This is a conservative analysis: it reports *possible* taint. Its limits are listed
in ADR-0009, ADR-0012 and ADR-0013.
"""

from __future__ import annotations

import heapq
import re
from dataclasses import dataclass, field
from functools import lru_cache

from .module import Function, Module
from .names import parse_python
from .values import CLEAN, SOURCE, Value, as_param, join
from .variables import Env
from .walker import Hit, Walker

#: Work allowed per file, in visited nodes. Real files stay far below it.
_WORK_PER_NODE = 40
_WORK_MINIMUM = 1_000_000


#: No tool, no source of taint and no sink can be written without one of these words.
#: Most files have none, and are not even indexed.
_TOOL_WORD = re.compile(r"\b(?:tool|call_tool|add_tool|from_function|FastMCP)\b")
_SOURCE_WORD = re.compile(_TOOL_WORD.pattern + r"|\bresource\b|\.[\s\\]*params\b")
_SINK_WORD = re.compile(
    "subprocess|system|popen|exec|eval|compile|read_sql|sqlalchemy|sqlmodel|run_query|fetch"
)


class AnalysisLimit(Exception):
    """The calls of a file are too entangled to follow in bounded time."""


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
    in_tool: bool = False  # in an MCP tool or resource handler, or in a function it feeds
    unsure: bool = False  # the sink itself is a guess


@dataclass
class _State:
    """What is known of one function. It only ever grows, so the analysis ends."""

    params: Env = field(default_factory=dict)
    returns: Value = CLEAN
    variables: Env = field(default_factory=dict)  # at the end, for inner functions
    left: Env = field(default_factory=dict)  # what inner functions write to its variables
    hits: list[Hit] = field(default_factory=list)
    callers: set[int] = field(default_factory=set)
    feeds: set[int] = field(default_factory=set)  # functions given a tainted argument


class Program:
    """Analyzes the functions of a file until nothing new is learned.

    A function is read again only when a parameter, a variable of the function
    around it, or the result of a function it calls has changed.
    """

    def __init__(self, module: Module) -> None:
        self.module = module
        self.states = [_State() for _ in module.functions]
        self.index_of = {id(function.node): function.index for function in module.functions}
        self._rank = self._callees_first()
        self._queue: list[tuple[int, int]] = []
        self._queued: set[int] = set()
        self._budget = _WORK_MINIMUM + _WORK_PER_NODE * sum(f.size for f in module.functions)

    def run(self) -> None:
        # What functions return first, then what the tools send into them.
        for function in self.module.functions:
            self._enqueue(function.index)
        self._drain()
        self._rank = [-rank for rank in self._rank]
        for index in self.module.tools | self.module.resources:
            for param, model in self.module.free_params(self.module.functions[index]):
                self.feed(index, param, as_param(SOURCE._replace(model=model)))
        self._drain()

    def _callees_first(self) -> list[int]:
        """Rank of each function in a depth-first walk of the calls, leaves first."""
        functions = self.module.functions
        rank = [0] * len(functions)
        entered: set[int] = set()
        count = 0
        for root in range(len(functions)):
            stack = [(root, False)]
            while stack:
                index, done = stack.pop()
                if done:
                    rank[index] = count
                    count += 1
                elif index not in entered:
                    entered.add(index)
                    stack.append((index, True))
                    for call in functions[index].calls:
                        call = self.module.callback(call) or call
                        callees = self.module.callees(call, index)
                        stack.extend((c.index, False) for c in callees if c.index not in entered)
        return rank

    def _enqueue(self, index: int) -> None:
        if index not in self._queued:
            self._queued.add(index)
            heapq.heappush(self._queue, (self._rank[index], index))

    def _drain(self) -> None:
        while self._queue:
            _, index = heapq.heappop(self._queue)
            self._queued.discard(index)
            self._analyze(self.module.functions[index])

    def _analyze(self, function: Function) -> None:
        self._budget -= function.size
        if self._budget < 0:
            raise AnalysisLimit("too many calls between functions to follow the input")
        walker = Walker(self, function)
        walker.run()
        state = self.states[function.index]
        state.hits = list(walker.hits.values())
        index = function.index
        while walker.left and (index := self.module.functions[index].parent):
            if _learn(self.states[index].left, walker.left):
                self._enqueue(index)
        returns = join(state.returns, walker.returns)
        if returns != state.returns:
            state.returns = returns
            for caller in state.callers:
                self._enqueue(caller)
        if function.children and _learn(state.variables, walker.env.now):
            inner = list(function.children)
            while inner:
                index = inner.pop()
                self._enqueue(index)
                inner.extend(self.module.functions[index].children)

    def feed(self, index: int, param: str, value: Value) -> None:
        """``param`` of a function may hold ``value``."""
        if _learn(self.states[index].params, {param: value}):
            self._enqueue(index)

    def reached_from_tools(self) -> set[int]:
        """Tool and resource handlers, the functions inside them and the ones they feed."""
        todo, reached = [*self.module.tools, *self.module.resources], set()
        while todo:
            index = todo.pop()
            if index not in reached:
                reached.add(index)
                todo.extend(self.states[index].feeds)
                todo.extend(self.module.functions[index].children)
        return reached


def _learn(known: Env, found: Env) -> bool:
    """Merge ``found`` into ``known``. True when it says something new."""
    changed = False
    for name, value in found.items():
        old = known.get(name)
        new = value if old is None else join(old, value)
        if new != old:
            known[name] = new
            changed = changed or new != CLEAN
    return changed


# --- Public API ----------------------------------------------------------------


def count_tool_handlers(source: str) -> int:
    """Number of MCP tool handlers the analysis recognizes. Raises like ``ast.parse``."""
    tree = parse_python(source)
    return len(Module(tree).tools) if _TOOL_WORD.search(source) else 0


def analyze_python(source: str) -> list[TaintFinding]:
    """Analyze Python source text and return sink findings (possibly tainted)."""
    return list(_analyze(source))


# One entry is enough: the engine runs every rule on a file before the next file.
@lru_cache(maxsize=1)
def _analyze(source: str) -> tuple[TaintFinding, ...]:
    if _SOURCE_WORD.search(source) is None or _SINK_WORD.search(source) is None:
        return ()
    try:
        tree = parse_python(source)
    except (SyntaxError, ValueError):
        return ()
    module = Module(tree)
    if not (module.tools or module.resources or module.reads_params):
        return ()
    program = Program(module)
    program.run()

    lines = source.splitlines()
    reached = program.reached_from_tools()
    findings = [
        _finding(hit, lines, index in reached)
        for index, state in enumerate(program.states)
        for hit in state.hits
    ]
    return tuple(sorted(findings, key=lambda f: (f.line, f.column, f.rule_id)))


def _finding(hit: Hit, lines: list[str], in_tool: bool) -> TaintFinding:
    node = hit.node
    line, end_line, end_column = node.lineno, node.end_lineno, node.end_col_offset
    return TaintFinding(
        rule_id=hit.rule_id,
        message=hit.message,
        line=line,
        column=node.col_offset + 1,
        end_line=line if end_line is None else end_line,
        end_column=(node.col_offset if end_column is None else end_column) + 1,
        snippet=lines[line - 1].rstrip("\n") if 0 < line <= len(lines) else None,
        in_tool=in_tool,
        unsure=hit.unsure,
    )
