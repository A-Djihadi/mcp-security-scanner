"""Reads one function body in order, tracking what each variable may hold.

Every node is visited, whatever its type: a construct nothing special is known
about passes on the taint of its parts. Branches are read apart and merged, so a
value that is replaced or protected on every path is no longer tainted.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable
from typing import TYPE_CHECKING, NamedTuple

from .argv import Arg, Argv, runs_tainted_code
from .module import Callee, Function
from .names import (
    ARGV_SINKS,
    BUILDER_METHODS,
    EXEC_SINKS,
    FETCHERS,
    ONLY_DATABASES,
    QUERY_HELPERS,
    RAW_METHODS,
    SHELL_SINKS,
    SQL_KEYWORDS,
    dotted_name,
    names_a_database,
    reads_as_sql,
)
from .values import (
    BUILT,
    CLEAN,
    CODE,
    DATABASE,
    FROM_PARAM,
    SHELL,
    SOURCE,
    SQL,
    SQL_TEXT,
    TABLE,
    TAINT,
    UNKNOWN,
    Value,
    as_list,
    as_own,
    as_param,
    carries,
    concat,
    join,
    without,
)
from .variables import Env, Exits, Variables

if TYPE_CHECKING:
    from .analyzer import Program

#: ``shell`` is the ninth positional parameter of ``subprocess.Popen``.
_SHELL_POSITION = 8

#: What a part passes on to the expression that contains it.
_CONTENT = TAINT | SQL_TEXT

#: Fields followed one by one for each object. What the next ones are given counts
#: for the whole object, so that hostile code cannot make a new object costly.
_MAX_FIELDS = 100

#: Times an outermost loop is read. Input that needs more turns to reach a sink, one
#: variable further at each turn, is missed.
_MAX_ROUNDS = 8

#: Methods that add their arguments to the container they are called on.
_ADDERS = frozenset(
    {"add", "append", "appendleft", "extend", "extendleft", "insert", "setdefault", "update"}
)
#: Methods that leave a list as it is. Any other one makes its content unknown.
_READERS = frozenset({"copy", "count", "index"})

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
_UNSURE_MESSAGE = (
    'possibly tainted value is given to "{sink}": a SQL injection if this object is a '
    "database, which nothing in this file shows"
)

Keywords = list[tuple[str | None, Value]]


class Hit(NamedTuple):
    """A tainted value reaching the sink called by ``node``."""

    node: ast.Call
    rule_id: str
    message: str
    unsure: bool  # the sink itself is a guess


class Walker:
    def __init__(self, program: Program, function: Function) -> None:
        self.program = program
        self.module = program.module
        self.names = program.module.names
        self.function = function
        self.returns = CLEAN
        self.hits: dict[tuple[int, int, str], Hit] = {}
        params = program.states[function.index].params
        given = {name: params.get(name, CLEAN) for name in function.params}
        self.env = Variables(given, self._unwritten)
        self._shared: set[str] = set()  # declared ``nonlocal`` or ``global``
        self._outer: list[Env] = []  # variables of the functions around this one
        while function.index:
            function = self.module.functions[function.parent]
            self._outer.append(program.states[function.index].variables)
        self._loops: list[Exits] = []  # the open ones
        self._turns: dict[int, Env] = {}  # what the turns of each loop left, joined
        self._learned = False  # a loop left something new since the outermost one started
        self._in_finally = False
        self._nonlocal: set[str] = set()
        self.left: Env = {}  # what this function may write to the ones around it
        self.env.left = program.states[self.function.index].left
        for name in sorted(self.env.left, key=len):  # an object before its fields
            self.env.set(name, self._known(name) or CLEAN)

    def run(self) -> None:
        self.env.watch()  # it may stop, or be left, after any value
        self._body(self.function.node.body)
        for name, value in self.env.unwatch().items():
            if name.partition(".")[0] in self._nonlocal:
                self.left[name] = as_own(value)

    # variables ---------------------------------------------------------------

    def _stored(self, name: str) -> Value | None:
        if (value := self.env.get(name)) is not None:
            return value
        return self._around(name)

    def _around(self, name: str) -> Value | None:
        """What the functions around this one leave in ``name``."""
        if "." in name and self.env.get(name.partition(".")[0]) is not None:
            return None  # a field of another object, one of this function
        for env in self._outer:
            if (value := env.get(name)) is not None:
                return as_own(value)
        return None

    def _unwritten(self, name: str) -> Value | None:
        """What ``name`` is worth where nothing was written to it.

        A field is worth what its object says.
        """
        if "." not in name:
            return self._around(name) if name in self._shared else None
        value = self._around(name)
        fields: list[str] = []  # from the closest object that is known
        while value is None:
            name, dot, attr = name.rpartition(".")
            if not dot:
                return None
            if attr == "params" and self.module.is_request(ast.Name(name.rpartition(".")[2])):
                value = SOURCE
            else:
                fields.append(attr)
                value = self._stored(name)
        for attr in reversed(fields):
            value = self._field(value, attr)
        return value

    def _known(self, name: str) -> Value | None:
        value = self._stored(name)
        return self._unwritten(name) if value is None else value

    def _field(self, value: Value, attr: str) -> Value:
        """The field ``attr`` of an object that is worth ``value``."""
        model = None
        if value.model is not None:
            is_closed, model = self.module.types.field(value.model, attr)
            if is_closed:
                return CLEAN
        return Value(value.mask & ~TABLE, model=model)

    def _write(self, name: str, value: Value) -> None:
        root, dot, _ = name.partition(".")
        fields = self.env.fields.get(root, {}) if dot else {}
        if len(fields) >= _MAX_FIELDS and name not in fields:
            if value.mask & _CONTENT:
                old = self._known(root) or CLEAN
                self.env.set(root, Value(old.mask | value.mask & _CONTENT))
            return
        self.env.set(name, value)

    def _bind(self, name: str, value: Value) -> None:
        """``name`` is now another object, which brings its own fields."""
        self._write(name, value)
        fields = self.env.fields.get(name.partition(".")[0])
        if not fields:
            return
        for field in sorted((f for f in fields if f.startswith(name + ".")), key=len):
            parent, _, attr = field.rpartition(".")
            own = self._field(value, attr) if parent == name else self._unwritten(field)
            # Even when it is the same value: a ``finally`` may repeat it elsewhere.
            self.env.set(field, own or CLEAN)

    # statements ----------------------------------------------------------------

    def _body(self, body: list[ast.stmt]) -> bool:
        """Visit statements in order. True when their end cannot be reached."""
        left = False
        for stmt in body:
            left = self._stmt(stmt) or left
        return left

    def _stmt(self, stmt: ast.stmt) -> bool:
        match stmt:
            case ast.Expr():
                if not isinstance(stmt.value, ast.Constant):
                    self._eval(stmt.value)
            case ast.Assign():
                self._assign_all(stmt.targets, stmt.value)
            case ast.AnnAssign():
                if stmt.value is not None:
                    self._assign_all([stmt.target], stmt.value)
            case ast.AugAssign():
                self._augment(stmt)
            case ast.Return():
                if stmt.value is not None:
                    self.returns = join(self.returns, self._eval(stmt.value))
                return True
            case ast.Raise():
                self._parts(stmt)
                return True
            case ast.Break() | ast.Continue():
                if self._loops:
                    self._loops[-1].add()
                return True
            case ast.If():
                return self._if(stmt)
            case ast.For() | ast.AsyncFor() | ast.While():
                self._loop(stmt)
            case ast.Try() | ast.TryStar():
                return self._try(stmt)
            case ast.With() | ast.AsyncWith():
                return self._with(stmt)
            case ast.Match():
                return self._match(stmt)
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                self._definition(stmt)
            case ast.Global() | ast.Nonlocal():
                self._shared.update(stmt.names)
                if isinstance(stmt, ast.Nonlocal):
                    self._nonlocal.update(stmt.names)
            case ast.ClassDef():
                for node in (*stmt.decorator_list, *stmt.bases, *stmt.keywords):
                    self._part(node)
                self.env.enter()
                self._body(stmt.body)
                self.env.leave()
            case _:
                self._parts(stmt)
        return False

    def _if(self, stmt: ast.If) -> bool:
        self._eval(stmt.test)
        ends: list[Env] = []
        for body in (stmt.body, stmt.orelse):
            self.env.enter()
            left = self._body(body)
            changes = self.env.leave()
            if not left:
                ends.append(changes)
        self.env.merge(ends)
        return not ends

    def _loop(self, stmt: ast.For | ast.AsyncFor | ast.While) -> None:
        # What a turn leaves reaches the start of the next one. The outermost loop is
        # read again until its turns leave nothing new, twice at least. A loop inside
        # it is read once each time and starts from what its own turns left the time
        # before: levels do not multiply the work.
        outermost = not self._loops
        if outermost:
            self._turns.clear()
        source = None if isinstance(stmt, ast.While) else self._eval(stmt.iter)
        for turn in range(_MAX_ROUNDS if outermost else 1):
            if outermost:
                self._learned = False
            left_before = self._turns.setdefault(id(stmt), {})
            self.env.merge([{}, left_before])
            if source is None:
                self._eval(stmt.test)
            exits = Exits(self.env)
            ends = [{}, exits.changes]  # {}: no turn at all
            self._loops.append(exits)
            self.env.enter()
            if source is not None:
                self._assign_item(stmt.target, stmt.iter, source)
            left = self._body(stmt.body)
            changes = self.env.leave()
            if not left:
                ends.append(changes)
            self._loops.pop()
            self.env.merge(ends)
            for changes in ends:
                self._remember(left_before, changes)
            if turn and not self._learned:
                break
        self._body(stmt.orelse)

    def _remember(self, known: Env, changes: Env) -> None:
        """Add ``changes`` to what the turns of a loop left."""
        for name, value in changes.items():
            old = known.get(name)
            new = known[name] = value if old is None else join(old, value)
            # The shape of a list may grow at every turn: it is not a reason to go on.
            if old is None or new.mask != old.mask or new.model != old.model:
                self._learned = True

    def _with(self, stmt: ast.With | ast.AsyncWith) -> bool:
        ignores = any(self._ignores_exceptions(item.context_expr) for item in stmt.items)
        if ignores:
            self.env.watch()
            self.env.enter()
        for item in stmt.items:
            value = self._eval(item.context_expr)
            if item.optional_vars is not None:
                self._assign(item.optional_vars, value)
        left = self._body(stmt.body)
        if not ignores:
            return left
        self.env.leave()
        self.env.merge([{}, self.env.unwatch()])  # it may have stopped anywhere
        return False

    def _ignores_exceptions(self, manager: ast.expr) -> bool:
        """True for ``contextlib.suppress(...)``, whatever name it is imported as."""
        dotted = dotted_name(manager.func) if isinstance(manager, ast.Call) else None
        return dotted is not None and self.names.is_suppress(dotted)

    def _try(self, stmt: ast.Try | ast.TryStar) -> bool:
        loop = self._loops[-1] if self._loops else None
        exits = 0 if loop is None else loop.count
        ends: list[Env] = []  # the ways to reach what follows
        self.env.watch()  # all but the ``finally``, which may run after any of it
        self.env.enter()
        self.env.watch()  # the body alone, for the handlers
        left = self._body(stmt.body)
        stopped = self.env.unwatch()
        left = self._body(stmt.orelse) or left
        changes = self.env.leave()
        if not left:
            ends.append(changes)
        self._handlers(stmt.handlers, stopped, ends)
        stopped = self.env.unwatch()
        after = ends or [{}, stopped]
        if not stmt.finalbody:
            self.env.merge(after)
            return not ends

        # Once as if the block had stopped anywhere, and once after its normal ends
        # to know what follows. Inside another ``finally`` the first reading serves
        # for both: levels must not multiply the work.
        around, self._in_finally = self._in_finally, True
        self.env.enter()
        self.env.merge([{}, stopped])
        self.env.enter()
        left = self._body(stmt.finalbody)
        changes = self.env.leave()
        self.env.leave()
        if loop is not None and loop.count > exits and not left:
            loop.through(changes)
        self.env.merge(after)
        if around:
            self.env.merge([changes])
        else:
            self._body(stmt.finalbody)
        self._in_finally = around
        return left or not ends

    def _handlers(self, handlers: list[ast.ExceptHandler], stopped: Env, ends: list[Env]) -> None:
        """Read the handlers of a body that ``stopped`` anywhere. Adds to ``ends``."""
        if not handlers:
            return
        self.env.enter()  # what every handler starts from
        self.env.merge([{}, stopped])
        handled: list[Env] = []
        for handler in handlers:
            self.env.enter()
            if handler.type is not None:
                self._eval(handler.type)
            left = self._body(handler.body)
            changes = self.env.leave()
            if not left:
                handled.append(changes)
        self.env.merge(handled)
        changes = self.env.leave()
        if handled:
            ends.append(changes)

    def _match(self, stmt: ast.Match) -> bool:
        subject = Value(self._eval(stmt.subject).mask & TAINT)
        ends: list[Env] = []
        complete = False
        for case in stmt.cases:
            self.env.enter()
            for node in ast.walk(case.pattern):
                if isinstance(node, ast.MatchMapping):
                    name = node.rest
                else:
                    name = node.name if isinstance(node, (ast.MatchAs, ast.MatchStar)) else None
                if name is not None:
                    self._bind(name, subject)
            if case.guard is not None:
                self._eval(case.guard)
            elif isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None:
                complete = True  # ``case _:``
            left = self._body(case.body)
            changes = self.env.leave()
            if not left:
                ends.append(changes)
        if not complete:
            ends.append({})
        self.env.merge(ends)
        return not ends

    def _definition(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """The body is analyzed on its own; decorators and defaults run here."""
        for decorator in node.decorator_list:
            self._eval(decorator)
        index = self.program.index_of[id(node)]
        for name, value in self._defaults(node.args):
            # No call gives it: like a variable of this function, it is not judged there.
            self._feed(index, name, value, as_own(value))

    def _defaults(self, args: ast.arguments) -> list[tuple[str, Value]]:
        positional = [*args.posonlyargs, *args.args]
        pairs = [
            *zip(positional[len(positional) - len(args.defaults) :], args.defaults),
            *zip(args.kwonlyargs, args.kw_defaults),
        ]
        return [(arg.arg, self._eval(default)) for arg, default in pairs if default is not None]

    def _parts(self, node: ast.AST) -> Value:
        """Visit every part of a node nothing special is known about."""
        mask = 0
        for child in ast.iter_child_nodes(node):
            mask |= self._part(child).mask
        return Value(mask & _CONTENT)

    def _part(self, node: ast.AST) -> Value:
        if isinstance(node, ast.expr):
            return self._eval(node)
        if isinstance(node, ast.stmt):
            self._stmt(node)
            return CLEAN
        return self._parts(node)

    # assignments -----------------------------------------------------------------

    def _assign_all(self, targets: list[ast.expr], value: ast.expr) -> None:
        first = targets[0]
        if (
            len(targets) == 1
            and isinstance(first, ast.Tuple)
            and isinstance(value, ast.Tuple)
            and len(first.elts) == len(value.elts)
            and not any(isinstance(elt, ast.Starred) for elt in (*first.elts, *value.elts))
        ):  # a, b = x, "constant"
            for target, each in zip(first.elts, [self._eval(elt) for elt in value.elts]):
                self._assign(target, each)
            return
        result = self._eval(value)
        for target in targets:
            self._assign(target, result)

    def _assign(self, target: ast.expr, value: Value) -> None:
        if isinstance(target, ast.Name):
            self._bind(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign(elt, Value(value.mask))
        elif isinstance(target, ast.Starred):
            self._assign(target.value, value)
        elif isinstance(target, ast.Attribute):
            self._eval(target.value)
            if (key := _variable(target)) is not None:
                self._bind(key, value)
        elif isinstance(target, ast.Subscript):
            self._eval(target.slice)
            self._eval(target.value)
            self._add_to(target.value, value.mask, UNKNOWN)

    def _assign_item(self, target: ast.expr, source: ast.expr, value: Value) -> None:
        """Bind a loop variable to an element of ``source``."""
        if (
            isinstance(source, ast.Call)
            and isinstance(source.func, ast.Name)
            and source.func.id == "enumerate"
            and isinstance(target, ast.Tuple)
            and len(target.elts) == 2
        ):
            self._assign(target.elts[0], CLEAN)  # the index is a number
            target = target.elts[1]
        self._assign(target, Value(value.mask & ~TABLE, model=value.model))

    def _augment(self, stmt: ast.AugAssign) -> None:
        added = self._eval(stmt.value)
        if isinstance(stmt.target, ast.Subscript):
            self._assign(stmt.target, added)
            return
        old = self._eval(stmt.target)
        argvs = None
        if old.argvs is not None:
            argvs = UNKNOWN
            if isinstance(stmt.op, ast.Add):
                argvs = concat([old.argvs, as_list(added)])
        self._assign(stmt.target, Value(old.mask | added.mask & _CONTENT, argvs))

    def _add_to(self, container: ast.expr, added: int, argvs: frozenset[Argv]) -> None:
        """``container`` now also holds ``added``. ``argvs`` is its shape if it is a list."""
        nested = isinstance(container, ast.Subscript)
        while isinstance(container, ast.Subscript):  # d["a"]["b"] = x taints d
            container = container.value
        if (key := _variable(container)) is None:
            return
        old = self._known(key) or CLEAN
        if nested or argvs is UNKNOWN:
            argvs = None if old.argvs is None else UNKNOWN
        self._write(key, Value(old.mask | added & _CONTENT, argvs))

    # expressions ------------------------------------------------------------------

    def _eval(self, node: ast.expr) -> Value:
        match node:
            case ast.Constant():
                is_sql = isinstance(node.value, str) and reads_as_sql(node.value)
                return Value(SQL_TEXT) if is_sql else CLEAN
            case ast.Name():
                if (value := self._stored(node.id)) is not None:
                    return value
                return Value(DATABASE) if self.names.is_database(node.id) else CLEAN
            case ast.Attribute():
                return self._attribute(node, self._eval(node.value))
            case ast.Call():
                return self._call(node)
            case ast.BinOp():
                return self._binary(node)
            case ast.List() | ast.Tuple():
                values = [self._eval(elt) for elt in node.elts]
                return Value(_union(values) & _CONTENT, _argv_of(node.elts, values))
            case ast.Dict():
                return Value(self._parts(node).mask | TABLE)
            case ast.Subscript():
                self._eval(node.slice)
                return self._eval(node.value)._replace(argvs=None)
            case ast.BoolOp():
                result = self._eval(node.values[0])
                for value in node.values[1:]:
                    result = join(result, self._eval(value))
                return result
            case ast.IfExp():
                self._eval(node.test)
                return join(self._eval(node.body), self._eval(node.orelse))
            case ast.NamedExpr():
                value = self._eval(node.value)
                self._assign(node.target, value)
                return value
            case ast.Compare() | ast.UnaryOp(op=ast.Not()):
                self._parts(node)
                return CLEAN  # a boolean holds no text
            case ast.Await() | ast.Starred():
                return self._eval(node.value)
            case ast.Yield() | ast.YieldFrom():
                if node.value is not None:
                    self.returns = join(self.returns, self._eval(node.value))
                return CLEAN
            case ast.ListComp() | ast.SetComp() | ast.GeneratorExp() | ast.DictComp():
                return self._comprehension(node)
            case ast.Lambda():
                return self._lambda(node)
            case _:
                return self._parts(node)

    def _attribute(self, node: ast.Attribute, value: Value) -> Value:
        """The attribute of an object that is worth ``value``."""
        if node.attr == "params" and self.module.is_request(node.value):
            return SOURCE
        if (key := _variable(node)) is not None and (stored := self._stored(key)) is not None:
            return stored
        return self._field(value, node.attr)

    def _binary(self, node: ast.BinOp) -> Value:
        rights = []
        left: ast.expr = node
        while isinstance(left, ast.BinOp):  # long concatenations lean to the left
            rights.append((left.op, left.right))
            left = left.left
        result = self._eval(left)
        for op, right in reversed(rights):
            other = self._eval(right)
            argvs = None
            if result.argvs is not None or other.argvs is not None:
                argvs = UNKNOWN
                if isinstance(op, ast.Add):
                    argvs = concat([as_list(result), as_list(other)])
            result = Value((result.mask | other.mask) & _CONTENT, argvs)
        return result

    def _comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp
    ) -> Value:
        targets = {
            name.id
            for generator in node.generators
            for name in ast.walk(generator.target)
            if isinstance(name, ast.Name)
        }
        hidden = self._hide(targets)
        self.env.watch()
        for generator in node.generators:
            self._assign_item(generator.target, generator.iter, self._eval(generator.iter))
            for test in generator.ifs:
                self._eval(test)
        if isinstance(node, ast.DictComp):
            mask = (self._eval(node.key).mask | self._eval(node.value).mask) & _CONTENT | TABLE
        else:
            mask = self._eval(node.elt).mask & _CONTENT
        self._restore(hidden)
        return Value(mask)

    def _lambda(self, node: ast.Lambda) -> Value:
        args = node.args
        every = (*args.posonlyargs, *args.args, args.vararg, *args.kwonlyargs, args.kwarg)
        given = {arg.arg: CLEAN for arg in every if arg is not None}
        given.update(self._defaults(args))
        hidden = self._hide(given)
        self.env.watch()
        for name, value in given.items():
            self._bind(name, value)
        value = self._eval(node.body)
        self._restore(hidden)
        return Value(value.mask & _CONTENT)

    def _hide(self, names: Iterable[str]) -> dict[str, Value | None]:
        """What to put back once a scope that has its own ``names`` ends."""
        fields = self.env.fields
        return {key: self.env.get(key) for name in names for key in (name, *fields.get(name, ()))}

    def _restore(self, hidden: dict[str, Value | None]) -> None:
        """End a watched scope whose ``hidden`` names do not exist outside."""
        for name, value in hidden.items():
            self.env.set(name, value)
        self.env.unwatch(hidden)

    # calls --------------------------------------------------------------------------

    def _call(self, node: ast.Call) -> Value:
        if (inner := self.module.callback(node)) is not None:
            # to_thread(f, x) is read as f(x), once what is not part of it is visited.
            self._eval(node.func)
            for arg in node.args:
                if arg is inner.func:
                    break
                self._eval(arg)
            return self._call(inner)

        func = node.func
        receiver = CLEAN
        if isinstance(func, ast.Attribute):  # read once: chains would double the work
            receiver = self._eval(func.value)
            callee = self._attribute(func, receiver)
        else:
            callee = self._eval(func)
        args = [self._eval(arg) for arg in node.args]
        keywords = [(keyword.arg, self._eval(keyword.value)) for keyword in node.keywords]
        given = _union([*args, *(value for _, value in keywords)]) & _CONTENT

        returned = CLEAN
        targets = self.module.callees(node, self.function.index)
        for target in targets:
            self._pass_arguments(target, node, args, keywords)
            state = self.program.states[target.index]
            state.callers.add(self.function.index)
            returned = join(returned, state.returns)
        # What the function makes of its parameters is judged here, by ``given``.
        own = returned.mask & ~FROM_PARAM

        dotted = dotted_name(func)
        if dotted is None:
            return Value(callee.mask | given)
        if targets and not self.names.is_imported(dotted.partition(".")[0]):
            return Value(callee.mask & TAINT | given | own, returned.argvs)

        if isinstance(func, ast.Attribute):
            self._mutate(func, node, args, given)
        self._check_shell(node, dotted, args, keywords)
        self._check_code(node, dotted, args, keywords)
        query = self._check_sql(node, dotted, receiver, args, keywords)
        if query is not None:
            return query

        mask = callee.mask & ~TABLE | given | own
        argvs = None
        if isinstance(func, ast.Attribute) and func.attr == "get" and receiver.mask & TABLE:
            default = args[1].mask if len(args) > 1 else 0
            mask = receiver.mask & ~TABLE | default  # the key is not returned
        elif isinstance(func, ast.Attribute) and func.attr == "copy":
            argvs = receiver.argvs
        elif dotted in ("list", "tuple") and len(args) == 1:
            argvs = args[0].argvs
        return Value(without(mask, self.names.protection(dotted)), argvs)

    def _pass_arguments(
        self, target: Callee, node: ast.Call, args: list[Value], keywords: Keywords
    ) -> None:
        """Tell a function of the file what its parameters may hold."""
        signature = self.module.functions[target.index].node.args
        names = [arg.arg for arg in (*signature.posonlyargs, *signature.args)][target.skip :]
        spread = 0  # what may land on any parameter: f(*x), f(**x)
        fixed = 0  # arguments whose parameter is known by position
        while fixed < min(len(args), len(names)) and not isinstance(node.args[fixed], ast.Starred):
            self._feed(target.index, names[fixed], args[fixed])
            fixed += 1
        if fixed < len(args):
            rest = args[fixed:]
            if fixed < len(names):  # stopped by f(*x)
                spread |= _union(rest)
            if signature.vararg is not None:
                shape = _argv_of(node.args[fixed:], rest)
                self._feed(target.index, signature.vararg.arg, Value(_union(rest), shape))
        known = {*names, *(arg.arg for arg in signature.kwonlyargs)}
        other = 0
        for name, value in keywords:
            if name is None:
                spread |= value.mask
            elif name in known:
                self._feed(target.index, name, value)
            else:
                other |= value.mask
        if spread & TAINT:
            for name in sorted(known - {*names[:fixed], *(name for name, _ in keywords)}):
                self._feed(target.index, name, Value(spread & _CONTENT))
        if signature.kwarg is not None:
            self._feed(target.index, signature.kwarg.arg, Value((spread | other) & _CONTENT))

    def _feed(self, index: int, param: str, value: Value, seen: Value | None = None) -> None:
        """``param`` may hold ``value``, which its function sees as ``seen``."""
        if value.mask & TAINT:
            self.program.states[self.function.index].feeds.add(index)
        if value != CLEAN:
            self.program.feed(index, param, as_param(value) if seen is None else seen)

    def _mutate(self, func: ast.Attribute, node: ast.Call, args: list[Value], given: int) -> None:
        """``cmd.append(x)`` extends the known list; other methods make it unknown."""
        key = _variable(func.value)
        old = (self._known(key) if key is not None else None) or CLEAN
        if func.attr not in _ADDERS:
            if old.argvs is not None and func.attr not in _READERS:
                self.env.set(key, Value(old.mask, UNKNOWN))
            return
        if old.argvs is None and not given:
            return
        argvs = UNKNOWN
        if func.attr == "append" and len(args) == 1:
            argvs = concat([as_list(old), _argv_of(node.args, args)])
        elif func.attr == "extend" and len(args) == 1:
            argvs = concat([as_list(old), as_list(args[0])])
        elif func.attr == "insert" and len(args) == 2 and _is_zero(node.args[0]):
            argvs = concat([_argv_of(node.args[1:], args[1:]), as_list(old)])
        self._add_to(func.value, given, argvs)

    # sinks ----------------------------------------------------------------------------

    def _check_shell(
        self, node: ast.Call, dotted: str, args: list[Value], keywords: Keywords
    ) -> None:
        sink = self.names.shell_sink(dotted)
        if sink is None:
            return
        command = _argument(args, keywords, (SHELL_SINKS[sink],))
        if sink in EXEC_SINKS and args:
            command = Value(_union(args), _argv_of(node.args, args))
        if not carries(command.mask, SHELL):
            return
        if sink not in EXEC_SINKS and (sink not in ARGV_SINKS or _may_use_shell(node)):
            self._record(node, "FLOW-shell-injection", sink)
        elif any(runs_tainted_code(argv) for argv in command.argvs or UNKNOWN):
            self._record(node, "FLOW-shell-injection", sink, _PROGRAM_MESSAGE)
        else:
            self._record(node, "FLOW-argument-injection", sink)

    def _check_code(
        self, node: ast.Call, dotted: str, args: list[Value], keywords: Keywords
    ) -> None:
        sink = self.names.code_sink(dotted)
        if sink is not None and carries(_argument(args, keywords, ("source",)).mask, CODE):
            self._record(node, "FLOW-code-eval", sink)

    def _check_sql(
        self, node: ast.Call, dotted: str, receiver: Value, args: list[Value], keywords: Keywords
    ) -> Value | None:
        """Report a tainted query. Returns the value of the call when it is a query."""
        method = isinstance(node.func, ast.Attribute)
        name = self.names.last_part(dotted)
        given = _union([*args, *(value for _, value in keywords)]) & TAINT
        if self.names.is_raw_text(dotted):
            if carries(_argument(args, keywords, ("text",)).mask, SQL):
                self._record(node, "FLOW-sql-injection", name)
            return Value(without(given, SQL) | BUILT)
        if self.names.is_query_builder(dotted):
            return Value(without(given, SQL) | BUILT)
        if receiver.mask & BUILT:
            return Value(receiver.mask | (given if name in RAW_METHODS else without(given, SQL)))
        if method and name in BUILDER_METHODS and not carries(receiver.mask | given, SQL):
            return Value(receiver.mask & ~TABLE | given | BUILT)

        sure = name in ONLY_DATABASES
        named = [(key, value) for key, value in keywords if key is not None or sure]
        query = _argument(args, named, SQL_KEYWORDS)
        if not carries(query.mask, SQL):
            return None
        if method and (name == "execute" or name in QUERY_HELPERS):
            sure = bool(
                receiver.mask & DATABASE
                or query.mask & SQL_TEXT
                or names_a_database(node.func.value)
            )
        elif method and name in FETCHERS:
            sure = bool(query.mask & SQL_TEXT)
        if sure:
            self._record(node, "FLOW-sql-injection", name)
        elif method and name == "execute":
            self._record(node, "FLOW-sql-injection", name, _UNSURE_MESSAGE, unsure=True)
        return None

    def _record(
        self,
        node: ast.Call,
        rule_id: str,
        sink: str,
        message: str | None = None,
        *,
        unsure: bool = False,
    ) -> None:
        # A loop is read twice, and its first turn may know less: keep the worst verdict.
        family = rule_id.replace("FLOW-argument-injection", "FLOW-shell-injection")
        key = (node.lineno, node.col_offset, family)
        if key in self.hits and (unsure or rule_id == "FLOW-argument-injection"):
            return
        text = (message or _MESSAGES[rule_id]).format(sink=sink)
        self.hits[key] = Hit(node, rule_id, text, unsure)


def _union(values: list[Value]) -> int:
    mask = 0
    for value in values:
        mask |= value.mask
    return mask


def _argv_of(nodes: list[ast.expr], values: list[Value]) -> frozenset[Argv]:
    """The argument list written as ``nodes``. Literals keep their text."""
    parts = []
    for node, value in zip(nodes, values):
        if isinstance(node, ast.Starred):
            parts.append(as_list(value))
            continue
        is_text = isinstance(node, ast.Constant) and isinstance(node.value, str)
        arg = Arg(node.value if is_text else None, carries(value.mask, SHELL))
        parts.append(frozenset({(arg,)}))
    return concat(parts)


def _variable(node: ast.expr) -> str | None:
    """The key a value is stored under: ``cmd``, ``self.cmd``."""
    dotted = dotted_name(node)
    return None if dotted is None or dotted.startswith("?") else dotted


def _argument(args: list[Value], keywords: Keywords, names: tuple[str, ...]) -> Value:
    """The first positional argument, or the one passed by name, or ``**options``."""
    if args:
        return args[0]
    by_name = [value for name, value in keywords if name in names]
    hidden = [value for name, value in keywords if name is None]
    return next(iter(by_name + hidden), CLEAN)


def _is_zero(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value == 0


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
