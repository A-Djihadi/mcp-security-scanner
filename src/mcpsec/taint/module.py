"""Index of one module: its functions, who they call, and which are MCP tools.

Built once per file by walking the tree without recursion. Nothing here depends
on taint; the analyzer asks "what does this call run?" and gets an answer that
never changes.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from .names import Names, last_name, names_a_request
from .types import Types

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

#: What registers an MCP tool handler, as a decorator or as a call, by last name.
#: FastMCP validates arguments against the annotations of the first one only.
_VALIDATED, _LOW_LEVEL = "tool", "call_tool"
#: What registers a resource, as a decorator or as a call.
_RESOURCE = "resource"
_URI_KEYWORDS = frozenset({"uri", "uri_template"})
_URI_PARAMS = re.compile(r"\{([^{}]*)\}")
#: Keywords that carry the function given to ``add_tool`` or ``Tool.from_function``.
_FUNCTION_KEYWORDS = frozenset({"fn", "func", "function"})

#: Calls that run the function they are given: position of that function.
_CALLBACKS = {
    "to_thread": 0,
    "run_sync": 0,
    "run_in_threadpool": 0,
    "submit": 0,
    "partial": 0,
    "map": 0,
    "run_in_executor": 1,
}
_THREADS = frozenset({"Thread", "Process"})

_FUNCTIONS = frozenset({ast.FunctionDef, ast.AsyncFunctionDef})
_BLOCKS = frozenset({ast.If, ast.Try, ast.With})
#: Nodes the index learns something from.
_NOTED = frozenset(
    {
        ast.AnnAssign, ast.Assign, ast.AsyncFor, ast.Attribute, ast.Call, ast.For, ast.Import,
        ast.ImportFrom, ast.Name, ast.NamedExpr, ast.TypeAlias, ast.arg, ast.withitem,
    }
)
_LEAVES = frozenset({ast.Load, ast.Store, ast.Del, ast.Constant})


@dataclass
class Function:
    """One function of the module. Index 0 is the module body itself."""

    index: int
    node: FunctionNode | ast.Module
    parent: int  # the function it is defined in
    owner: str | None = None  # the class it is a method of
    params: tuple[str, ...] = ()
    calls: list[ast.Call] = field(default_factory=list)
    children: list[int] = field(default_factory=list)
    size: int = 0  # number of nodes, to bound the work

    def decorated_with(self, name: str) -> bool:
        return not isinstance(self.node, ast.Module) and any(
            isinstance(dec, ast.Name) and dec.id == name for dec in self.node.decorator_list
        )


@dataclass(frozen=True)
class Callee:
    index: int
    skip: int  # 1 when the first parameter is the object, not an argument


class Module:
    def __init__(self, tree: ast.Module) -> None:
        self.names = Names()
        self.functions = [Function(0, tree, 0)]
        self._params: list[ast.expr] = []  # objects whose ``.params`` is read
        self._requests: set[str] = set()  # names annotated with a request type
        self._local: dict[tuple[int, str], list[int]] = {}  # (scope, name) -> functions
        self._methods: dict[str, dict[str, list[int]]] = {}  # class -> name -> functions
        self._bases: dict[str, list[ast.expr]] = {}
        #: Expressions a name was given anywhere: aliases, lists, loop sources.
        self._assigned: dict[str, list[ast.expr]] = {}
        self.types = Types(self.names, self._assigned, lambda scope: self.functions[scope].parent)
        self._class_fields: set[int] = set()  # nodes naming a field, not a variable
        self._annotated: list[tuple[str, ast.expr]] = []
        self._created: list[tuple[str, ast.expr, int]] = []
        self._instances: dict[str, set[str]] = {}  # variable or attribute -> classes
        self._callees: dict[int, list[Callee]] = {}
        self._callbacks: dict[int, ast.Call | None] = {}
        self._walk(tree)
        self._find_instances()
        self.reads_params = any(self.is_request(node) for node in self._params)
        #: Tool handlers, with True when the framework validates their arguments.
        self.tools: dict[int, bool] = {}
        #: Functions that serve a resource, with the parameters found in its address.
        #: None: the address is not written there, any parameter may be in it.
        self.resources: dict[int, frozenset[str] | None] = {}
        self._find_tools()

    # building ---------------------------------------------------------------

    def _walk(self, tree: ast.Module) -> None:
        stack: list[tuple[ast.AST, int, str | None]] = [(tree, 0, None)]
        while stack:
            node, scope, owner = stack.pop()
            inner_owner = None
            kind = type(node)
            if kind in _FUNCTIONS:
                scope = self._add_function(node, scope, owner)
            elif kind is ast.ClassDef:
                self.names.bound.add(node.name)
                self.types.add_class(node, scope)
                self._methods.setdefault(node.name, {})
                self._bases.setdefault(node.name, []).extend(node.bases)
                inner_owner = node.name
            elif owner is not None and kind in _BLOCKS:
                inner_owner = owner  # ``if TYPE_CHECKING:`` in a class body
            elif kind in _NOTED:
                if owner is not None and kind is ast.AnnAssign:
                    self._class_fields.add(id(node.target))
                self._note(node, scope)
            self.functions[scope].size += 1
            for name in node._fields:  # ast.iter_child_nodes, without the operators
                value = getattr(node, name, None)
                if isinstance(value, list):
                    for item in value:
                        if isinstance(item, ast.AST):
                            stack.append((item, scope, inner_owner))
                elif isinstance(value, ast.AST) and type(value) not in _LEAVES:
                    stack.append((value, scope, inner_owner))

    def _add_function(self, node: FunctionNode, scope: int, owner: str | None) -> int:
        args = node.args
        every = (*args.posonlyargs, *args.args, args.vararg, *args.kwonlyargs, args.kwarg)
        params = tuple(arg.arg for arg in every if arg is not None)
        function = Function(len(self.functions), node, scope, owner, params)
        self.functions.append(function)
        self.functions[scope].children.append(function.index)
        self.names.bound.add(node.name)
        for param in params:
            self.types.bind(param, function.index)
        if owner is None:
            self.types.bind(node.name, scope)
            self._local.setdefault((scope, node.name), []).append(function.index)
        else:
            self._methods[owner].setdefault(node.name, []).append(function.index)
        return function.index

    def _note(self, node: ast.AST, scope: int) -> None:
        if isinstance(node, ast.Call):
            self.functions[scope].calls.append(node)
        elif isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Store):
                self.names.bound.add(node.id)
                if id(node) not in self._class_fields:
                    self.types.bind(node.id, scope)
        elif isinstance(node, ast.arg):
            self.names.bound.add(node.arg)
            if node.annotation is not None:
                self._annotated.append((node.arg, node.annotation))
        elif isinstance(node, ast.Attribute):
            if node.attr == "params":
                self._params.append(node.value)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            self.names.add_import(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            self._note_assignment(node, scope)
        elif isinstance(node, (ast.For, ast.AsyncFor)) and isinstance(node.target, ast.Name):
            self._assigned.setdefault(node.target.id, []).append(node.iter)
        elif isinstance(node, ast.TypeAlias):
            self._assigned.setdefault(node.name.id, []).append(node.value)
        elif isinstance(node, ast.withitem):
            name = last_name(node.optional_vars) if node.optional_vars is not None else None
            if name is not None:
                self._created.append((name, node.context_expr, scope))

    def _note_assignment(self, node: ast.Assign | ast.AnnAssign | ast.NamedExpr, scope: int) -> None:
        for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
            if (name := last_name(target)) is None:
                continue
            if isinstance(node, ast.AnnAssign):
                self._annotated.append((name, node.annotation))
            if node.value is not None:
                self._assigned.setdefault(name, []).append(node.value)
                self._created.append((name, node.value, scope))

    def is_request(self, node: ast.expr) -> bool:
        """True when ``node.params`` is what a caller sent, not an own attribute."""
        return names_a_request(node) or last_name(node) in self._requests

    # classes ----------------------------------------------------------------

    def _find_instances(self) -> None:
        for name, annotation in self._annotated:
            is_text = isinstance(annotation, ast.Constant) and isinstance(annotation.value, str)
            if (annotation.value if is_text else last_name(annotation) or "").endswith("Request"):
                self._requests.add(name)
        if not self._methods:
            return
        for name, annotation in self._annotated:
            self._instances.setdefault(name, set()).update(self._classes_in(annotation))
        for name, value, scope in self._created:
            if isinstance(value, (ast.Call, ast.Await)):
                self._instances.setdefault(name, set()).update(self._classes_of(value, scope))
        self._callees.clear()  # resolved before every instance was known

    def _classes_in(self, annotation: ast.expr | None) -> set[str]:
        """Classes of this file named by an annotation: ``Box | None``, ``"Box"``."""
        found = set()
        for node in ast.walk(annotation) if annotation is not None else ():
            name = node.id if isinstance(node, ast.Name) else None
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                name = node.value
            if name in self._methods:
                found.add(name)
        return found

    def _classes_of(self, node: ast.expr, scope: int) -> set[str]:
        """Classes of this file ``node`` may be, or be an instance of."""
        while isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, ast.Name):
            if node.id in ("self", "cls") and (owner := self._enclosing_class(scope)):
                return {owner}
            if node.id in self._methods:
                return {node.id}
            return self._instances.get(node.id, set())
        if isinstance(node, ast.Attribute):
            return self._instances.get(node.attr, set())
        if not isinstance(node, ast.Call):
            return set()
        if isinstance(node.func, ast.Name):
            if node.func.id in self._methods:
                return {node.func.id}
            if node.func.id == "super" and (owner := self._enclosing_class(scope)):
                bases = {last_name(base) for base in self._bases[owner]}
                return {base for base in bases if base in self._methods}
        found = set()
        for callee in self.callees(node, scope):
            found |= self._classes_in(self.functions[callee.index].node.returns)
        return found

    def _enclosing_class(self, scope: int) -> str | None:
        while scope:
            if (owner := self.functions[scope].owner) is not None:
                return owner
            scope = self.functions[scope].parent
        return None

    def _find_methods(self, owner: str, name: str) -> list[int]:
        """Methods called ``name`` of a class, or of the first base that has some."""
        todo, seen = [owner], set()
        while todo:
            current = todo.pop(0)
            if current in seen or current not in self._methods:
                continue
            seen.add(current)
            if found := self._methods[current].get(name):
                return found
            todo.extend(base for node in self._bases[current] if (base := last_name(node)))
        return []

    # calls --------------------------------------------------------------------

    def callees(self, call: ast.Call, scope: int) -> list[Callee]:
        """Functions of this file that ``call`` may run."""
        if id(call) not in self._callees:
            self._callees[id(call)] = self._find_callees(call.func, scope)
        return self._callees[id(call)]

    def _find_callees(self, func: ast.expr, scope: int) -> list[Callee]:
        if isinstance(func, ast.Name):
            if (found := self._visible(func.id, scope)) is not None:
                return [Callee(index, 0) for index in found]
            return [Callee(index, 1) for index in self._find_methods(func.id, "__init__")]
        if not isinstance(func, ast.Attribute):
            return []
        on_class = isinstance(func.value, ast.Name) and func.value.id in self._methods
        callees = []
        for owner in sorted(self._classes_of(func.value, scope)):
            for index in self._find_methods(owner, func.attr):
                function = self.functions[index]
                bound = not on_class or function.decorated_with("classmethod")
                callees.append(
                    Callee(index, int(bound and not function.decorated_with("staticmethod")))
                )
        return callees

    def _visible(self, name: str, scope: int) -> list[int] | None:
        """Functions ``name`` refers to in ``scope``. None: it is not a function."""
        while True:
            if (found := self._local.get((scope, name))) is not None:
                return found
            if scope == 0:
                return None
            if name in self.functions[scope].params:
                return []
            scope = self.functions[scope].parent

    def callback(self, call: ast.Call) -> ast.Call | None:
        """``to_thread(f, x)`` as the call ``f(x)`` it makes, None for other calls."""
        if id(call) not in self._callbacks:
            self._callbacks[id(call)] = _callback(call)
        return self._callbacks[id(call)]

    # tools ----------------------------------------------------------------------

    def _find_tools(self) -> None:
        for function in self.functions[1:]:
            names = {
                last_name(dec.func if isinstance(dec, ast.Call) else dec)
                for dec in function.node.decorator_list
            }
            if _LOW_LEVEL in names or _VALIDATED in names:
                self.tools[function.index] = _LOW_LEVEL not in names
            for dec in function.node.decorator_list:
                if isinstance(dec, ast.Call) and last_name(dec.func) == _RESOURCE:
                    self._add_resource(function.index, dec.args[:1], dec.keywords)
        for function in self.functions:
            for call in function.calls:
                for expr, validated in _registered(call):
                    for index in self._functions_in(expr, function.index):
                        self.tools[index] = validated and self.tools.get(index, True)
                for expr, uri, keywords in _registered_resource(call):
                    for index in self._functions_in(expr, function.index):
                        self._add_resource(index, uri, keywords)

    def _add_resource(self, index: int, uri: list[ast.expr], keywords: list[ast.keyword]) -> None:
        """Note a function whose resource has parameters: ``log://{name}``."""
        given = [*uri, *(k.value for k in keywords if k.arg in _URI_KEYWORDS)]
        address = given[0].value if given and isinstance(given[0], ast.Constant) else None
        params = _params_of(address) if isinstance(address, str) else None
        if params is None or not params <= set(self.functions[index].params):
            self.resources[index] = None  # unknown, or given under another name
        elif params:
            self.resources[index] = params

    def _functions_in(self, expr: ast.expr, scope: int) -> set[int]:
        """Functions ``expr`` refers to, through variables, lists and loops."""
        found: set[int] = set()
        seen: set[int] = set()
        todo = [expr]
        while todo:
            node = todo.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            if isinstance(node, ast.Name):
                visible = self._visible(node.id, scope)
                found.update(visible or ())
                if not visible:
                    todo.extend(self._assigned.get(node.id, ()))
            elif isinstance(node, ast.Attribute):
                found.update(callee.index for callee in self._find_callees(node, scope))
            elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
                todo.extend(node.elts)
            elif isinstance(node, ast.Dict):
                todo.extend(node.values)
            elif isinstance(node, ast.Call) and last_name(node.func) == "values":
                todo.append(node.func.value)  # for f in TOOLS.values()
        return found

    def free_params(self, function: Function) -> list[tuple[str, str | None]]:
        """Parameters of a tool or a resource that may hold any text the caller sends.

        Each comes with the pydantic model of this file it is an instance of, if any:
        some fields of a model may not hold a text.
        """
        args = function.node.args
        named = [*args.posonlyargs, *args.args]
        if function.owner is not None and not function.decorated_with("staticmethod"):
            named = named[1:]  # self
        named += [*args.kwonlyargs, *(arg for arg in (args.vararg, args.kwarg) if arg is not None)]
        if not self.tools.get(function.index, True):
            return [(arg.arg, None) for arg in named]
        in_uri = self.resources.get(function.index)
        if in_uri is not None and function.index not in self.tools:
            named = [arg for arg in named if arg.arg in in_uri]
        return [
            (arg.arg, self.types.model(arg.annotation, function.parent))
            for arg in named
            if not self.types.is_closed(arg.annotation, function.parent)
        ]


def _registered(call: ast.Call) -> list[tuple[ast.expr, bool]]:
    """Expressions that ``call`` registers as tools: ``add_tool(f)``, ``tool()(f)``."""
    if isinstance(call.func, ast.Call):
        name = last_name(call.func.func)
        if name in (_VALIDATED, _LOW_LEVEL) and call.args:
            return [(call.args[0], name == _VALIDATED)]
        return []
    name = last_name(call.func)
    if name == "FastMCP":
        return [(keyword.value, True) for keyword in call.keywords if keyword.arg == "tools"]
    if name == "from_function":
        owner = last_name(call.func.value) if isinstance(call.func, ast.Attribute) else None
        if owner is None or not owner.endswith("Tool"):
            return []
    elif name not in (_VALIDATED, "add_tool"):
        return []
    given = call.args[:1] + [k.value for k in call.keywords if k.arg in _FUNCTION_KEYWORDS]
    return [(expr, True) for expr in given]


def _registered_resource(
    call: ast.Call,
) -> list[tuple[ast.expr, list[ast.expr], list[ast.keyword]]]:
    """Function, address and options of ``resource(uri)(f)`` or ``from_function(f, uri)``."""
    if isinstance(call.func, ast.Call):
        inner = call.func
        if last_name(inner.func) == _RESOURCE and call.args:
            return [(call.args[0], inner.args[:1], inner.keywords)]
        return []
    if last_name(call.func) != "from_function" or not isinstance(call.func, ast.Attribute):
        return []
    if not (last_name(call.func.value) or "").endswith("ResourceTemplate"):
        return []
    given = call.args[:1] + [k.value for k in call.keywords if k.arg in _FUNCTION_KEYWORDS]
    return [(expr, call.args[1:2], call.keywords) for expr in given]


def _params_of(uri: str) -> frozenset[str]:
    """Parameters of ``log://{name}``, ``{path*}``, ``{+path}`` or ``{?from,to}``."""
    return frozenset(
        re.sub(r"\*$|:\d+$", "", name.strip()).replace("-", "_")
        for expression in _URI_PARAMS.findall(uri)
        for name in expression.lstrip("+#./;?&").split(",")
    )


def _callback(call: ast.Call) -> ast.Call | None:
    name = last_name(call.func)
    func: ast.expr | None = None
    args, keywords = call.args, call.keywords
    if name in _THREADS:
        given = {keyword.arg: keyword.value for keyword in keywords}
        func = given.get("target")
        args = [ast.Starred(given["args"], ast.Load())] if "args" in given else []
        if isinstance(given.get("args"), (ast.Tuple, ast.List)):
            args = given["args"].elts
        keywords = [ast.keyword(None, given["kwargs"])] if "kwargs" in given else []
    elif name in _CALLBACKS and len(args) > _CALLBACKS[name]:
        position = _CALLBACKS[name]
        func, args = args[position], args[position + 1 :]
    if not isinstance(func, (ast.Name, ast.Attribute)):
        return None
    return ast.copy_location(ast.Call(func, args, keywords), call)
