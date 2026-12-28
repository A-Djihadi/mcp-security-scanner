"""Which values an annotation lets through when pydantic checks it (ADR-0013).

A parameter is not free input when no value of its type can hold a text chosen by
the caller: the type is *closed*. Anything not recognized here is assumed open.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass, field

from .names import Names, dotted_name, last_name, parse_python

_PYDANTIC_TYPES = (
    "PositiveInt", "NegativeInt", "NonNegativeInt", "NonPositiveInt", "StrictInt",
    "PositiveFloat", "NegativeFloat", "NonNegativeFloat", "NonPositiveFloat", "StrictFloat",
    "FiniteFloat", "StrictBool", "ByteSize", "PastDate", "FutureDate", "PastDatetime",
    "FutureDatetime", "AwareDatetime", "NaiveDatetime", "UUID1", "UUID3", "UUID4", "UUID5",
    "UUID6", "UUID7", "UUID8",
)
#: ``ipaddress.IPv6Address`` is not here: the zone of an address is any text.
_CLOSED = frozenset(
    {
        "int", "float", "bool", "datetime.date", "datetime.datetime", "datetime.time",
        "datetime.timedelta", "decimal.Decimal", "uuid.UUID", "ipaddress.IPv4Address",
        *(f"{module}.{name}" for module in ("pydantic", "pydantic.types") for name in _PYDANTIC_TYPES),
    }
)
#: Functions that return such a type. ``constr`` does not.
_CLOSED_CALLS = frozenset(
    f"{module}.{name}"
    for module in ("pydantic", "pydantic.types")
    for name in ("conint", "confloat", "condecimal", "condate")
)
_ENUMS = frozenset(
    {"enum.Enum", "enum.IntEnum", "enum.StrEnum", "enum.Flag", "enum.IntFlag", "enum.ReprEnum"}
)
_ENUM_MIXINS = frozenset({"str", "int", "float"})
_MODELS = frozenset({"pydantic.BaseModel", "pydantic.main.BaseModel"})

_COLLECTIONS = frozenset({"list", "tuple", "set", "frozenset", "dict"})
_TYPING = ("typing.", "typing_extensions.")
_TYPING_COLLECTIONS = frozenset(
    {"Optional", "Union", "List", "Tuple", "Set", "FrozenSet", "Sequence", "Dict", "Mapping"}
)
_MAX_DEPTH = 8  # aliases of aliases

#: Methods that let a class accept values its body does not tell.
_HOOKS = frozenset({"__get_pydantic_core_schema__", "__get_validators__"})
_ENUM_HOOKS = _HOOKS | {"_missing_"}
_MODEL_HOOKS = _HOOKS | {"__new__", "__getattribute__"}
#: Ways to fill a model without a check.
_UNCHECKED = frozenset(
    {"setattr", "__setattr__", "__dict__", "model_construct", "construct", "model_copy"}
)
_VALIDATORS = frozenset({"field_validator", "validator"})
#: Decorators of a method that do not change a field by themselves.
_HARMLESS = frozenset(
    {
        "property", "cached_property", "computed_field", "classmethod", "staticmethod", "override",
        "model_validator", "root_validator", "field_serializer", "model_serializer",
    }
)


@dataclass(frozen=True)
class _Class:
    node: ast.ClassDef
    scope: int  # the function it is defined in


@dataclass
class _Model:
    """A pydantic model of the file, with the fields of its bases."""

    fields: dict[str, list[tuple[ast.expr, int]]] = field(default_factory=dict)
    unchecked: set[str] = field(default_factory=set)  # fields whose type proves nothing
    only_fields: bool = True  # no extra values


class Types:
    """The annotations of one file. Filled by the module index, then only read."""

    def __init__(
        self, names: Names, assigned: dict[str, list[ast.expr]], parent: Callable[[int], int]
    ) -> None:
        self._names = names
        self._assigned = assigned
        self._parent = parent  # the function around a function
        self._bound: dict[str, set[int]] = {}  # name -> functions that give it a value
        self._classes: dict[str, list[_Class]] = {}
        self._closed: dict[tuple[str, int], bool] = {}
        self._models: dict[str, _Model | None] = {}

    def bind(self, name: str, scope: int) -> None:
        self._bound.setdefault(name, set()).add(scope)

    def add_class(self, node: ast.ClassDef, scope: int) -> None:
        self.bind(node.name, scope)
        self._classes.setdefault(node.name, []).append(_Class(node, scope))

    # questions ----------------------------------------------------------------

    def is_closed(self, node: ast.expr | None, scope: int, depth: int = 0) -> bool:
        """True when no value of this annotation, read in ``scope``, holds a free text."""
        if node is None or depth > _MAX_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            if not isinstance(node.value, str):
                return node.value is None or node.value is ...
            return self.is_closed(_parsed(node.value), scope, depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self.is_closed(node.left, scope, depth) and self.is_closed(
                node.right, scope, depth
            )
        if isinstance(node, ast.Subscript):
            kind, items = self._generic(node, scope)
            return kind == "Literal" or (
                kind is not None and all(self.is_closed(item, scope, depth + 1) for item in items)
            )
        if isinstance(node, ast.Call):
            return self._means(node.func, scope, _CLOSED_CALLS | _ENUMS)
        name = dotted_name(node)
        if name is None:
            return False
        if (name, scope) not in self._closed:
            self._closed[name, scope] = False  # a type that contains itself
            self._closed[name, scope] = self._is_closed_name(node, name, scope, depth)
        return self._closed[name, scope]

    def model(self, node: ast.expr | None, scope: int, depth: int = 0) -> str | None:
        """The model of this file whose fields a value of this annotation has.

        A list of models counts as its model: it has no field of its own.
        """
        if node is None or depth > _MAX_DEPTH:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            parts = [_parsed(node.value)]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            parts = [node.left, node.right]
        elif isinstance(node, ast.Subscript):
            kind, parts = self._generic(node, scope)
            if kind is None:
                return None
        elif isinstance(node, ast.Name) and node.id in self._classes:
            return node.id if self._model(node.id, scope) is not None else None
        elif isinstance(node, ast.Name) and self._is_bound(node.id, scope):
            parts = self._assigned.get(node.id, [])  # an alias
        else:
            return None
        models = {
            self.model(part, scope, depth + 1)
            for part in parts
            if not self.is_closed(part, scope, depth + 1)
        }
        return models.pop() if len(models) == 1 else None

    def field(self, model: str, name: str) -> tuple[bool, str | None]:
        """Whether a field of ``model`` is closed, and the model it is an instance of."""
        known = self._models.get(model)
        declared = known.fields.get(name) if known is not None else None
        if not declared or name in known.unchecked:
            return False, None
        if all(self.is_closed(annotation, scope) for annotation, scope in declared):
            return True, None
        return False, self.model(*declared[0]) if len(declared) == 1 else None

    # names --------------------------------------------------------------------

    def _is_bound(self, name: str, scope: int) -> bool:
        """True when the file gives ``name`` a value that ``scope`` can see."""
        scopes = self._bound.get(name, set())
        while scopes and scope not in scopes:
            if scope == 0:
                return False
            scope = self._parent(scope)
        return bool(scopes)

    def _means(self, node: ast.expr, scope: int, known: frozenset[str]) -> bool:
        """True when ``node`` can be nothing but one of the ``known`` names."""
        name = dotted_name(node)
        return (
            name is not None
            and not self._is_bound(name.partition(".")[0], scope)
            and self._names.resolve(name) <= known
        )

    def _is_closed_name(self, node: ast.expr, name: str, scope: int, depth: int) -> bool:
        if name.rpartition(".")[2] == "Context" and name not in self._classes:
            return True  # given by the framework, not by the caller
        if not self._is_bound(name.partition(".")[0], scope):
            return self._means(node, scope, _CLOSED)
        if self._names.is_imported(name) and not self._names.resolve(name) <= _CLOSED | _ENUMS:
            return False  # try: from x import T, except ImportError: T = int
        if name in self._classes:
            return self._is_enum(name, scope) or self._is_closed_model(name, scope)
        aliases = self._assigned.get(name, [])
        return len(aliases) == 1 and self.is_closed(aliases[0], scope, depth + 1)

    def _generic(self, node: ast.Subscript, scope: int) -> tuple[str | None, list[ast.expr]]:
        """``list[int]`` -> ``list`` and its items. None: not a known generic type."""
        items = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
        name = dotted_name(node.value) or ""
        if self._is_bound(name.partition(".")[0], scope):
            return None, items
        targets = self._names.resolve(name)
        if targets <= _COLLECTIONS:
            return name, items
        kinds = {target.rpartition(".")[2] for target in targets if target.startswith(_TYPING)}
        if len(kinds) != 1 or not all(target.startswith(_TYPING) for target in targets):
            return None, items
        (kind,) = kinds
        if kind == "Annotated":
            return (None if any(map(_changes_value, items[1:])) else kind), items[:1]
        return (kind if kind == "Literal" or kind in _TYPING_COLLECTIONS else None), items

    # classes ------------------------------------------------------------------

    def _class(self, name: str, scope: int, hooks: frozenset[str]) -> _Class | None:
        """The only thing ``name`` can be, when that is a class without ``hooks``."""
        found = self._classes.get(name, [])
        if len(found) != 1 or name in self._assigned or not self._is_bound(name, scope):
            return None
        if self._names.is_imported(name) and not self._names.resolve(name) <= _ENUMS | _MODELS:
            return None
        (only,) = found
        if not all(
            self._means(dec, only.scope, frozenset({"enum.unique"}))
            for dec in only.node.decorator_list
        ):
            return None
        for node in ast.walk(only.node):
            if isinstance(node, ast.FunctionDef) and node.name in hooks:
                return None
            if isinstance(node, ast.Name) and node.id in hooks:
                return None
        return only

    def _is_enum(self, name: str, scope: int, depth: int = 0) -> bool:
        """An enumeration of this file: its values are written in it."""
        found = self._class(name, scope, _ENUM_HOOKS)
        if found is None or depth > _MAX_DEPTH or found.node.keywords:
            return False
        others = [
            base for base in found.node.bases if not self._means(base, found.scope, _ENUM_MIXINS)
        ]
        return bool(others) and all(
            self._means(base, found.scope, _ENUMS)
            or (isinstance(base, ast.Name) and self._is_enum(base.id, found.scope, depth + 1))
            for base in others
        )

    def _is_closed_model(self, name: str, scope: int) -> bool:
        model = self._model(name, scope)
        return (
            model is not None
            and model.only_fields
            and all(self.field(name, each)[0] for each in model.fields)
        )

    def _model(self, name: str, scope: int) -> _Model | None:
        if name not in self._models:
            self._models[name] = None  # a class that inherits from itself
            self._models[name] = self._read_model(name, scope)
        return self._models[name]

    def _read_model(self, name: str, scope: int) -> _Model | None:
        found = self._class(name, scope, _MODEL_HOOKS)
        if found is None or not found.node.bases:
            return None
        model = _Model()
        for base in found.node.bases:
            if self._means(base, found.scope, _MODELS):
                continue
            parent = self._model(base.id, found.scope) if isinstance(base, ast.Name) else None
            if parent is None:
                return None  # a class of another file may change everything
            for each, declared in parent.fields.items():
                model.fields.setdefault(each, []).extend(declared)
            model.unchecked |= parent.unchecked
            model.only_fields &= parent.only_fields
        return model if _read_body(model, found) else None


def _read_body(model: _Model, found: _Class) -> bool:
    """Add what the body of a class declares. False when it cannot be trusted."""
    if any(keyword.arg in (None, "metaclass") for keyword in found.node.keywords):
        return False
    for stmt in found.node.body:
        match stmt:
            case ast.AnnAssign(target=ast.Name(id=name)) if name != "model_config":
                if not name.startswith("_"):  # private: not read from the input
                    model.fields.setdefault(name, []).append((stmt.annotation, found.scope))
            case ast.Assign() | ast.AnnAssign():
                target = stmt.targets[0] if isinstance(stmt, ast.Assign) else stmt.target
                if last_name(target) == "model_config":
                    model.only_fields &= _is_literal_config(stmt.value)
                elif not isinstance(stmt.value, ast.Constant):
                    model.unchecked.add("*")  # check = field_validator("n")(f)
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                model.unchecked |= _fields_changed_by(stmt)
            case ast.ClassDef():
                model.only_fields = False  # ``class Config``
            case ast.Expr() | ast.Pass():
                pass
            case _:
                return False
    for node in ast.walk(found.node):
        if last_name(node) in _UNCHECKED:
            return False
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
            model.unchecked.add(node.attr)  # self.n = self.text
        if isinstance(node, ast.keyword) and node.arg == "extra":
            model.only_fields &= _refuses_others(node.value)
    if "*" in model.unchecked:
        model.unchecked |= model.fields.keys()
    return True


def _is_literal_config(value: ast.expr | None) -> bool:
    """``ConfigDict(...)``, whose ``extra`` is read apart."""
    return (
        isinstance(value, ast.Call)
        and last_name(value.func) == "ConfigDict"
        and not value.args
        and all(keyword.arg is not None for keyword in value.keywords)
    )


def _refuses_others(extra: ast.expr) -> bool:
    return isinstance(extra, ast.Constant) and extra.value in ("forbid", "ignore")


def _fields_changed_by(method: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Fields that a validator may give any value, ``*`` for all of them."""
    changed: set[str] = set()
    for decorator in method.decorator_list:
        call = decorator if isinstance(decorator, ast.Call) else ast.Call(decorator, [], [])
        name = last_name(call.func)
        if name in _HARMLESS or (isinstance(decorator, ast.Attribute) and name == "setter"):
            continue
        if name not in _VALIDATORS:
            return {"*"}
        options = {
            keyword.arg: keyword.value.value if isinstance(keyword.value, ast.Constant) else "?"
            for keyword in call.keywords
        }
        if options.get("mode") == "before" or options.get("pre") is True:
            continue  # the type is checked after it
        args = method.args
        sees_others = len(args.posonlyargs + args.args) > 2 or args.vararg or args.kwarg
        if sees_others or options.get("mode", "after") != "after":
            for arg in call.args:
                is_name = isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                changed.add(arg.value if is_name else "*")
    return changed


def _changes_value(metadata: ast.expr) -> bool:
    """``SkipValidation`` or ``BeforeValidator(f)``: the type no longer tells the value."""
    name = last_name(metadata.func if isinstance(metadata, ast.Call) else metadata) or ""
    return name.endswith("Validator") or name == "SkipValidation"


def _parsed(annotation: str) -> ast.expr | None:
    try:
        return parse_python(annotation, "eval").body
    except (SyntaxError, ValueError):
        return None
