# ADR-0013: Follow input inside a file, and believe what the framework checks

**Status:** accepted. Amends [ADR-0009](0009-taint-flow-analysis.md) and
[ADR-0012](0012-fewer-false-alarms.md).

## Context

Tried on small MCP servers written for the purpose, the flow rules missed ordinary flaws
(`return os.system(f"ping {host}") == 0`, a command built in one function and run in another)
and reported standard safe code (`int(x)`, `n: int`, `insert(User).values(name=x)`). One file of
1,200 small functions took 45 seconds.

## Decision

**Visit every node.** The walker passes on the taint of the parts of any node it has no special
case for. A construct added to Python later is visited too. Only booleans are known to hold no text.

**Follow branches.** Each branch is read apart and the results are merged. `x = int(x)` protects
what follows; the same line in one branch only does not. A branch that returns or raises leaves
nothing behind. A branch costs what it changes, not what the function holds: it is undone from a
journal instead of working on a copy of every variable.

**A block may stop anywhere.** An exception can leave from any statement of a `try` body, so its
handlers start from every value each variable had since the `try` began, nested blocks included. A
`finally` also runs after an uncaught exception, a `return` or a `raise`: it sees the same, plus
what the handlers and the `else` gave. What follows the statement sees only its normal ends, the
body or a handler that finished. To tell the two apart a `finally` is read twice, and once inside
another `finally`, so that levels do not multiply the work. A `break` or a `continue` takes what the
`finally` changes to the end of the loop. After `with contextlib.suppress(...)`, under any
name it is imported as, the code goes on from every value of the block.

**A field is worth what its object says until it is written.** After
`if not args.path: args.path = "."`, `args.path` may still hold the input: where paths meet, one that
did not write a field brings the value the field had before, taken from its object. When a name is
given another object, its fields are those of the new object. One hundred fields are followed for each
object. The next ones are worth what the object says, and input written to them counts for all of it.

**A turn of a loop reaches the next ones.** What a turn leaves is where the next one may start. The
outermost loop is read until its turns leave nothing new, twice at least and eight times at most. A
loop inside it is read once each time, and starts from what its own turns left the time before: nested
loops do not multiply the work.

**Follow arguments inside a file.** An argument given to a function, method or inner function of
the same file taints the matching parameter there, with the shape of the argument list
(`run(["git", "log", x])` stays a warning). The alert is on the dangerous call, once, however many
tools reach it. What a function returns is still judged as in ADR-0012.

**An inner function shares the variables around it.** A default value (`def inner(p, q=name)`) is
computed in the function around, so its input counts whatever the call gives. What an inner function
may write to a `nonlocal` variable, at any point of its body, is added to every value that variable
has in the functions around it. The order of the calls is not looked at.

**Bounded work.** A function is read again only when one of its parameters, a variable around it,
or the result of a function it calls has changed. What is known only grows, so this ends. A budget
proportional to the size of the file stops anything else: the file is then reported as not read,
exit code 2. The four rules share one analysis.

**One danger, one protection.** Taint is one bit per danger. `shlex.quote` clears the shell bit,
`psycopg.sql.Identifier` the SQL bit, `int`, `float`, `bool`, `len` and `uuid.UUID` all of them.
`html.escape` clears none. `ipaddress.ip_address` is not on the list: the zone of an IPv6 address
accepts any text.

**Believe the types that FastMCP checks.** A parameter of a `tool` is not a source when no value of
its type can hold a text chosen by the caller. `taint/types.py` lists these types: numbers, dates,
`UUID`, `Decimal`, `IPv4Address`, the numeric and date types of pydantic, `Literal`, an `Enum` of the
file, and unions, `Annotated` and collections of them. A type that is not on the list is a source:
`str`, `Path`, `HttpUrl`, `EmailStr`, `constr()`, `IPv6Address` (the zone of an address is any text).

A field of a pydantic model defined in the file follows the same rule, one field at a time:
`args.count` is silent and `args.name` is not. The type proves nothing, and the field stays a
source, when the model inherits from a class of another file, when a validator may replace the
value (`plain`, `wrap`, or one that sees the other fields), or when a method assigns the field. An
`Enum` with `_missing_` is a source too: it may accept any text.

Both implementations validate the arguments with pydantic before the call:

- MCP Python SDK, `call_fn_with_arg_validation` calls `arg_model.model_validate` then the function
  ([v1.25.0](https://github.com/modelcontextprotocol/python-sdk/blob/v1.25.0/src/mcp/server/fastmcp/utilities/func_metadata.py)),
  and the same in
  [v2.4.1](https://github.com/modelcontextprotocol/python-sdk/blob/v2.4.1/src/mcp/server/mcpserver/utilities/func_metadata.py);
- FastMCP, `_validate_input` calls `type_adapter.validate_python`
  ([v4.2.11](https://github.com/PrefectHQ/fastmcp/blob/v4.2.11/fastmcp_slim/fastmcp/tools/function_tool.py)).

**A resource with parameters is an entry point.** In `@mcp.resource("log://{name}")`, `name` comes
from the address the caller asks for. Only the parameters found in the address are sources; all of
them when it is not written as a literal. The types are believed as for a tool, because both
implementations wrap the function in pydantic's `validate_call`:

- MCP Python SDK, `ResourceTemplate.from_function`
  ([v1.25.0](https://github.com/modelcontextprotocol/python-sdk/blob/v1.25.0/src/mcp/server/fastmcp/resources/templates.py),
  [v2.4.1](https://github.com/modelcontextprotocol/python-sdk/blob/v2.4.1/src/mcp/server/mcpserver/resources/templates.py));
- FastMCP, `FunctionResourceTemplate.from_function`
  ([v4.2.11](https://github.com/PrefectHQ/fastmcp/blob/v4.2.11/fastmcp_slim/fastmcp/resources/template.py)).

`SkipValidation` or a custom validator in `Annotated` cancels this. So does `call_tool`: the
low-level server checks arguments against the JSON schema the author wrote, if there is one
([v1.25.0](https://github.com/modelcontextprotocol/python-sdk/blob/v1.25.0/src/mcp/server/lowlevel/server.py)),
not against Python annotations.

**SQLAlchemy.** A query built by `select`, `insert`, `update` or `delete` binds the values given to
its methods. `text()` and `literal_column()` take raw SQL: input there is an error by itself, in
whatever it is placed.

**`execute()` on an unknown object is a warning.** It is an error when something shows a database:
the object comes from a database module, is named like one, or the text reads as SQL.
`execute_query`, `run_query` and `execute_sql` count only on such an object, `fetch` only with SQL
text.

**`.params` of a request only.** `self.params` is not what a caller sent. Real servers showed this
to be the first cause of false errors.

## What we accept to miss

- Input that goes through another file, an attribute shared by two methods, a global changed by
  another function, or a table of handlers.
- A dangerous function under another name (`run = os.system`, `getattr(os, "system")`), a
  `partial` completed later, or a lambda called with the input.
- Programs and libraries that are not in the tables (`paramiko`, `pexpect`, `os.exec*`,
  `os.spawn*`).
- The arguments of an MCP prompt.
- A block interrupted inside a context manager that absorbs exceptions, other than a direct call to
  `contextlib.suppress`: one written in the project, one from another library, or a `suppress(...)`
  kept in a variable first. It is read as an ordinary `with`, which ends or lets the exception out.
- Input that needs more than eight turns of a loop to reach a dangerous call, passed from one variable
  to another at each turn.
- An inner function knows the last value of a variable of the function around it, not the ones
  before: with `a = name`, then `a = inner()` where `inner` returns `a`, the input is lost.
- An object that an inner function changes without `nonlocal` (`items.append(p)`, `job.name = p`), and
  what one inner function writes to a `nonlocal` variable that another one has just set.
- An assignment inside an `and` or an `or` is read as always done: after
  `flag() and (line := "a")`, `line` is taken for `"a"` even if it held input. Real tools hardly ever
  do this, and keeping the old value would report protected code.
- `shlex.quote` is trusted wherever the result is placed, also as the name of the program.

## What we accept to report wrongly

- A protection inside a helper (`def q(v): return shlex.quote(v)`), and a check against a list of
  allowed values (`if x not in ALLOWED: raise`).
- A field of a dataclass or a `TypedDict`, and an `Enum` whose `_missing_` only returns its own
  members.
- A call to a function whose name was given to something else in the same scope.
- A value read from a database with a parameterized query, then used to build another one.
- A handler that uses a variable given raw input, then a safe value, when nothing between the two
  can fail. Every statement is assumed to be able to.
- A value that an inner `finally` always replaces, in the handler of an outer `try`. The same after a
  loop left by a `break` or a `continue` that goes through the `finally`.
- A key of a dictionary that held input and is then always replaced (`args["name"] = "a"`). Keys are not
  followed one by one: a dictionary can be changed through a computed key, `update` or another name,
  and forgetting its input would lose real flows.
- A `nonlocal` variable that an inner function gives input to, then made safe in the function around
  (`line = shlex.quote(line)`): the inner function may run again. The same for a variable of the same
  name in a function further out.
- A field made safe on an object, once a call returns that object under the same name
  (`args = args.model_copy()`). It is read as a new object.
- A tool whose purpose is to run the SQL or the command it is given. The flow is real; whether it is
  acceptable depends on who can call the tool.

## Considered options

- **Judge a call by what the function does with its parameters** (drop the taint when it is quoted
  inside): rejected for now. The analysis does not see attributes shared between methods, so it
  would silence real flows.
- **Trust annotations everywhere**: rejected. Python does not check them; only the framework does,
  and only on tools and resources.
