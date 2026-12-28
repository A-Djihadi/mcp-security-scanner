"""The names the analysis knows: dangerous calls, protections, database modules.

Everything is matched by its fully-qualified name once the imports of the file
are resolved (``from subprocess import run as r``, ``import os as o``).
"""

from __future__ import annotations

import ast
import re
import warnings
from typing import Literal

from .values import OWN, SHELL, SQL

#: Shell sinks, and the keyword that names their command.
SHELL_SINKS = {
    "os.system": "command",
    "os.popen": "cmd",
    "subprocess.run": "args",
    "subprocess.call": "args",
    "subprocess.check_call": "args",
    "subprocess.check_output": "args",
    "subprocess.Popen": "args",
    "subprocess.getoutput": "cmd",
    "subprocess.getstatusoutput": "cmd",
    "asyncio.create_subprocess_shell": "cmd",
    "asyncio.subprocess.create_subprocess_shell": "cmd",
    "asyncio.create_subprocess_exec": "program",
    "asyncio.subprocess.create_subprocess_exec": "program",
}

#: Shell sinks that take an argument list and start no shell by default.
ARGV_SINKS = frozenset(name for name, keyword in SHELL_SINKS.items() if keyword == "args")

#: Shell sinks whose positional arguments are the argument list. Never a shell.
EXEC_SINKS = frozenset(name for name, keyword in SHELL_SINKS.items() if keyword == "program")

#: Code-eval sinks, builtins.
CODE_SINKS = frozenset({"eval", "exec", "compile"})

#: SQL sinks, matched by the last name. Nothing but a database has these.
#: ``execute`` alone may belong to anything: without a sign of a database, a warning.
ONLY_DATABASES = frozenset(
    {"executemany", "executescript", "exec_driver_sql", "read_sql", "read_sql_query"}
)
#: Usual names of the method that wraps ``execute``. A sink on a database only.
QUERY_HELPERS = frozenset({"execute_query", "execute_sql", "run_query"})
#: asyncpg. Too common a name: a sink only when the text reads as SQL.
FETCHERS = frozenset({"fetch", "fetchrow", "fetchval"})
SQL_KEYWORDS = ("sql", "query", "statement", "operation", "sql_script")

#: Documented, versioned list of protections, each with the dangers it removes.
#: Any other function is assumed to protect from nothing. ``html.escape`` is not
#: here: HTML is not one of the dangers. Neither is ``ipaddress.ip_address``: the
#: zone of an IPv6 address may be any text (``fe80::1%;id``).
SANITIZERS = {
    "shlex.quote": SHELL,
    "shlex.join": SHELL,
    "sqlalchemy.sql.literal": SQL,
    "psycopg.sql.Identifier": SQL,
    "psycopg.sql.Literal": SQL,
    "psycopg2.sql.Identifier": SQL,
    "psycopg2.sql.Literal": SQL,
    # The result cannot hold free text.
    "int": OWN,
    "float": OWN,
    "bool": OWN,
    "len": OWN,
    "uuid.UUID": OWN,
}

_SQLALCHEMY = frozenset({"sqlalchemy", "sqlmodel"})
#: SQLAlchemy functions that start a query. They bind the values they are given.
_BUILDERS = frozenset(
    {"select", "insert", "update", "delete", "exists", "union", "union_all", "intersect", "except_"}
)
#: The same, as methods of a table: ``users.insert().values(...)``.
BUILDER_METHODS = frozenset({"select", "insert", "update", "delete"})
#: Methods of a built query that take raw SQL, not values.
RAW_METHODS = frozenset(
    {"prefix_with", "suffix_with", "with_hint", "with_statement_hint", "op", "format"}
)
#: SQLAlchemy functions whose argument is raw SQL.
_RAW_TEXT = frozenset({"text", "literal_column"})

_DATABASE_MODULES = frozenset(
    {
        "MySQLdb", "aiomysql", "aioodbc", "aiopg", "aiosqlite", "asyncpg", "clickhouse_connect",
        "clickhouse_driver", "cx_Oracle", "databases", "duckdb", "mariadb", "mysql", "oracledb",
        "peewee", "psycopg", "psycopg2", "psycopg_pool", "pymssql", "pymysql", "pyodbc",
        "redshift_connector", "snowflake", "sqlalchemy", "sqlite3", "sqlmodel", "trino",
    }
)
_DATABASE_WORDS = frozenset(
    {
        "clickhouse", "con", "conn", "connection", "cnx", "cur", "cursor", "database", "db",
        "duckdb", "mariadb", "mssql", "mysql", "pg", "postgres", "postgresql", "redshift",
        "session", "snowflake", "sql", "sqlite", "transaction", "tx", "txn",
    }
)
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")

# Uppercase words count anywhere, lowercase ones only at the start of the text.
_SQL_ANYWHERE = re.compile(
    r"\b(?:SELECT|INSERT\s+INTO|DELETE\s+FROM|FROM|WHERE|ORDER\s+BY|GROUP\s+BY|VALUES)\b"
)
_SQL_START = re.compile(
    r"\s*(?:select|with|insert|update|delete|replace|create|drop|alter|truncate|pragma|explain"
    r"|show|describe|merge)\s",
    re.IGNORECASE,
)


def parse_python(source: str, mode: Literal["exec", "eval"] = "exec") -> ast.Module | ast.Expression:
    """Parse scanned code. Raises like ``ast.parse``.

    Python warns about the code it compiles, on the terminal of whoever runs the scan.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(source, mode=mode)


def reads_as_sql(text: str) -> bool:
    head = text[:4000]
    return _SQL_START.match(head) is not None or _SQL_ANYWHERE.search(head) is not None


def dotted_name(node: ast.AST) -> str | None:
    """Resolve a callable to its dotted name (``subprocess.run``, ``eval``)."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif parts:
        parts.append("?")  # method of an expression: ``make().run``
    else:
        return None
    return ".".join(reversed(parts))


def names_a_request(node: ast.AST) -> bool:
    """True for ``request``, ``ctx.tool_request`` and ``get_request()``."""
    name = last_name(node.func if isinstance(node, ast.Call) else node)
    return name is not None and not {"req", "request"}.isdisjoint(_words(name))


def last_name(node: ast.AST) -> str | None:
    """``tool`` for ``tool``, ``mcp.tool`` and ``make().tool``."""
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else None


def names_a_database(node: ast.AST) -> bool:
    """True when the receiver of a method is called like a database: ``self.db_conn``."""
    while True:
        if (name := last_name(node)) is not None and _has_database_word(name):
            return True
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Await)):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            return False


def _has_database_word(name: str) -> bool:
    return not _DATABASE_WORDS.isdisjoint(_words(name))


def _words(name: str) -> list[str]:
    """``self.dbConn`` and ``db_conn`` -> ``db``, ``conn``."""
    return [word.lower() for word in _WORD.findall(name)]


class Names:
    """What the names of one module refer to, from its import statements."""

    def __init__(self) -> None:
        self.bound: set[str] = set()  # functions, classes, variables, parameters
        self._imports: dict[str, set[str]] = {}
        self._uses_sqlalchemy = False
        self._databases: dict[str, bool] = {}

    def add_import(self, node: ast.Import | ast.ImportFrom) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                self._add(alias.asname or top, alias.name if alias.asname else top)
            return
        module = "." * node.level + (node.module or "")
        for alias in node.names:
            if alias.name != "*":
                self._add(alias.asname or alias.name, f"{module}.{alias.name}")
                continue
            for known in (*SHELL_SINKS, *SANITIZERS, "sqlalchemy.text"):
                if known.rpartition(".")[0] == module:
                    self._add(known.rpartition(".")[2], known)

    def _add(self, name: str, target: str) -> None:
        self._imports.setdefault(name, set()).add(target)
        root = target.lstrip(".").partition(".")[0]
        self._uses_sqlalchemy |= root in _SQLALCHEMY or root == "flask_sqlalchemy"

    def is_imported(self, name: str) -> bool:
        return name in self._imports

    def resolve(self, dotted: str) -> set[str]:
        head, dot, rest = dotted.partition(".")
        return {
            (target + dot + rest).removeprefix("builtins.")
            for target in self._imports.get(head, {head})
        }

    def last_part(self, dotted: str) -> str:
        """Last name of what ``dotted`` refers to (``rs`` -> ``read_sql``)."""
        return min(self.resolve(dotted)).rpartition(".")[2]

    def is_only(self, dotted: str, known: frozenset[str]) -> bool:
        """True only when ``dotted`` can be nothing but one of ``known``."""
        return dotted.partition(".")[0] not in self.bound and self.resolve(dotted) <= known

    def shell_sink(self, dotted: str) -> str | None:
        """The sink ``dotted`` may be. One possible meaning is enough."""
        return min(self.resolve(dotted) & SHELL_SINKS.keys(), default=None)

    def is_suppress(self, dotted: str) -> bool:
        return "contextlib.suppress" in self.resolve(dotted)

    def code_sink(self, dotted: str) -> str | None:
        return min(self.resolve(dotted) & CODE_SINKS, default=None)

    def protection(self, dotted: str) -> int:
        """The dangers that calling ``dotted`` removes, whatever it refers to."""
        if dotted.partition(".")[0] in self.bound:
            return 0
        removed = OWN
        for name in self.resolve(dotted):
            removed &= SANITIZERS.get(name, 0)
        return removed

    def is_query_builder(self, dotted: str) -> bool:
        return self._is_sqlalchemy(dotted, _BUILDERS)

    def is_raw_text(self, dotted: str) -> bool:
        """``sqlalchemy.text``, also behind an object: ``db.text`` of Flask-SQLAlchemy."""
        if self._is_sqlalchemy(dotted, _RAW_TEXT):
            return True
        head, dot, _ = dotted.partition(".")
        return (
            self._uses_sqlalchemy
            and (bool(dot) or head not in self.bound)
            and dotted.rpartition(".")[2] in _RAW_TEXT
        )

    def _is_sqlalchemy(self, dotted: str, last_names: frozenset[str]) -> bool:
        return any(
            name.partition(".")[0] in _SQLALCHEMY and name.rpartition(".")[2] in last_names
            for name in self.resolve(dotted)
        )

    def is_database(self, name: str) -> bool:
        """True for a name imported from a database driver, or from a ``db`` module."""
        if name not in self._databases:
            targets = [target.lstrip(".") for target in self._imports.get(name, ())]
            self._databases[name] = any(
                target.partition(".")[0] in _DATABASE_MODULES or _has_database_word(target)
                for target in targets
            )
        return self._databases[name]
