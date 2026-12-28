# ADR-0014: Read JavaScript and TypeScript with tree-sitter, and follow them with the same engine

**Status:** accepted for the dependency (owner, 28 December 2026), proposed for the rest. Amends
[ADR-0009](0009-taint-flow-analysis.md), which left JavaScript and TypeScript out. Tickets:
[tickets-0.4.md](../tickets-0.4.md). Cases: [acceptance-0.4.md](../acceptance-0.4.md).

## Context

The flow rules read Python only. In the strict sample of our study, JavaScript and TypeScript are
60 % of the lines and Python 31 %. A server written in TypeScript gets no injection check.

Everything below was measured on 28 December 2026 on two private sets of public repositories: the
**study** (79 repositories with JS or TS) and the **calibration set** (22, chosen for their Python).
Their code was read, never installed or run. Numbers about repositories come from throwaway
scripts, so they are orders of magnitude, not proofs.

## Decision 1: `tree-sitter` with its two separate grammars, as an extra

```toml
[project.optional-dependencies]
js = ["tree-sitter==0.27.0", "tree-sitter-javascript==0.25.0", "tree-sitter-typescript==0.23.2"]
```

| | Separate grammars | `tree-sitter-language-pack` 2.3.0 | Written in Python: `esprima2` 6.0.0 |
|---|---|---|---|
| Last release | runtime 2026-11-23, JS 2025-09-01, TS 2024-11-11 | 2026-12-27 | 2026-04-22 |
| License | MIT | MIT | BSD-2-Clause |
| Installed size, Linux x86-64 | 6.0 MB | 9.6 MB, plus a download at first use | 0.4 MB |
| Ready-made packages for 3.13 and 3.14 | Linux (glibc 2.28; musl on x86-64), macOS and Windows, both processors | Windows, Linux with glibc 2.34, macOS 15 on Apple processors | any |
| TypeScript | yes | yes | no: `Unexpected token :` |
| Incomplete file | tree, with the errors marked | tree, with the errors marked | exception, nothing is read |

Installed and run on Linux x86-64 with 3.13 and 3.14. The other systems were checked by resolving
wheels only, not run.

- **The pack is refused.** Asked for one grammar with an empty cache, it downloaded a 29 MB archive.
  A default scan makes no network call (ADR-0007). On the systems its last version does not cover,
  the resolver silently installs an older one (1.23.1 or 0.13.0).
- **Parsers written in Python are refused.** None of those tried reads TypeScript. `calmjs.parse`
  1.3.4 stops at `import`. `esprima` 4.0.1 has no wheel and dates from 2018. `tree-sitter-languages`
  1.10.2 has no wheel after 3.12.
- **Known weak points.** The TypeScript grammar has had no release for two years. Linux musl on ARM
  has no wheel of the runtime. There the extra needs a compiler; the base install does not change.
- The TSX grammar alone would save one package, but it fails on 10 of 1,874 JavaScript files where
  the JavaScript grammar fails on 2. Both stay.

`pyyaml` stays the only base dependency. Without the extra, the files stay listed as "not
analyzed", with one more line that names the extra.

### What it reads

| Source files, generated folders left out | Study | Calibration |
|---|---:|---:|
| Files | 4,773 | 12,509 |
| Read without any error | 98.72 % | 99.25 % |
| Text inside an error | 0.001 % | 0.034 % |
| Parsing, one process | 17.7 s | 34.2 s |

Most errors are in type syntax the grammar does not know (`typeof import("x")`, `export type *`).
They hide no code. Eleven files of 17,282, tests apart, have an error elsewhere. Peak memory was 402 MB,
caused by one generated file; without files over 1 MB the runs of the prototype on the study
stayed under 252 MB. Hence:

- A `.d.ts` file holds no code. It is counted as read and not analyzed further.
- A file over 1 MB, or with a line of 5,000 bytes or more, is generated. It is listed under
  "not analyzed" as `JavaScript (generated)` or `TypeScript (generated)`. This is 34 files of the
  study, 21 MB of its 58.
- A file with an error is analyzed all the same. It is also reported as partly read, exit code 2,
  unless every error lies inside a type or an `export type` statement.

## Decision 2: lower JavaScript to the tree the engine already reads

`taint/` reads nodes of Python's `ast`. A new reader turns a JavaScript or TypeScript file into the
same nodes, and the engine follows them. The *common form* is the subset of `ast` that `walker.py`
handles; no new set of classes is created.

| Way | New code | Changed in the engine | Risk for Python |
|---|---:|---:|---|
| **A. Lower to `ast`** (chosen) | about 1,000 lines | about 100 lines | low: the tables become a parameter |
| B. A neutral form for both languages | about 1,300 lines | 1,836 lines: `walker`, `module`, `types`, `names` | high: all that 0.3.0 proved is rewritten |
| C. A second engine beside the first | at least 1,270 lines, plus the reader | 0 | none, but each fix is written twice |

A was tried. A prototype of 807 lines, kept out of this repository, was run with the 0.3.0 engine
**unchanged**: only its tables of names were swapped. It finds 40 of the 40 flaws of the acceptance
list and leaves 39 of the 40 safe programs alone. The same author wrote the list and the
prototype, and corrected it after a first run at 38 and 30. This proves the way is open, not that
the result is good. For B and C the numbers are the current size of the files concerned.

Option C is what the current work on interrupted blocks argues against: that fix changes over 100
lines of the engine. With A, JavaScript gets it for free. The prototype gives the same result on
that branch.

### What keeps the guarantees of 0.3.0

- **Each node read once.** The lowered tree is a tree: no node object appears twice in it.
  `const { a, b } = f(x)` first stores `f(x)` in a hidden variable. A test compares the identities.
- **A branch costs what it changes, an interrupted block loses nothing.** Both live in
  `variables.py` and `walker.py`. The reader only has to give the right shape: `try`, `if`, loops.
  `switch` becomes a loop that runs once, so `break` and falling through to the next case are the
  engine's own exits, and no case is copied.
- **Bounded work.** The budget is proportional to the lowered tree, as today.
- **Python does not move.** The 421 cases of `test_taint.py` and `test_flow_engine.py` pass without
  edit, and the alerts on a fixed set of Python repositories are the same before and after.

### Interface

One module, `mcpsec/taint/javascript/`, with one function:

```python
def analyze_javascript(sources: Mapping[str, str], entries: Sequence[str]) -> list[TaintFinding]
```

`sources` maps a path to its text, `entries` are the files that declare a tool. It is pure: no disk,
no network. `TaintFinding` gains `path`. Importing `mcpsec` never imports `tree_sitter`.

The names the engine knows (`SHELL_SINKS`, `SANITIZERS` and the others) move into a `Catalog` that
`Names` receives. Python and JavaScript each have one. A JavaScript name that means something in
Python only (`int`, `len`, `self`) is renamed by the reader, in one place.

## Decision 3: follow imports, two files away

This is the largest difference with Python, and the numbers leave no choice. In the study, 552 tools
are declared by a direct call. The handler is written in the call in 528 of them, and never
imported by name. But the dangerous call is elsewhere:

| Shell and SQL calls of the study, server code | Number |
|---|---:|
| In the file that declares a tool | 1 |
| One import away | 260 |
| Two imports away | 9 |
| Not linked by relative imports (build scripts, other packages, commands) | 151 |

One repository holds about 200 of them, so the ratio is not a law. Still, a reader limited to one
file would look at almost nothing.

The unit of analysis becomes a group: the files of a repository that declare a tool, and what they
import by a relative path, at most two imports away. A re-export does not count as a step. A
`javascript_program` target carries the group; rules stay pure functions of one target (ADR-0002).

- Followed: `import { a as b }`, `import * as`, default imports, `export { a } from`, `export *`,
  with `.js` written for `.ts`, and `index` files.
- Not followed: `@/lib/x` and other aliases, packages of the same monorepo, `import()` of a
  computed name.
- Above 4 MB of linked text, imports are not followed for that repository and the report says so.
  Of 73 repositories only one is above. Followed in full, it took 1.1 GB and 47 s.

## Decision 4: what is a tool, a danger, a protection

Forms found in server code, both sets: 494 `registerTool`, 208 `tool`, 12 `addTool`, 37
`setRequestHandler` for `tools/call` in 13 repositories, with 494 objects that only describe a tool.
0.4.0 reads the first, second and fourth. `addTool` appears in one repository and waits.

**Input.** The first parameter of a handler. The second one comes from the SDK. When no input
schema is given, the only parameter comes from the SDK too.

**Types that close the input.** 550 of the 1,691 zod fields measured are numbers, booleans,
enumerations or literals. They cannot carry a command, because the SDK checks the arguments
*before* the handler and gives it the checked copy:

- version 1.32.3: `validateToolInput` calls `safeParseAsync(schemaToParse, args ?? {})`, throws when
  it fails, returns `parseResult.data`; `executeToolHandler` comes after it
  ([`src/server/mcp.ts`](https://github.com/modelcontextprotocol/typescript-sdk/blob/1.32.3/src/server/mcp.ts), lines 271 and 316 to 350);
- version 2.6.0: the same with `validateStandardSchema`
  ([`packages/server/src/server/mcp.ts`](https://github.com/modelcontextprotocol/typescript-sdk/blob/v2.6.0/packages/server/src/server/mcp.ts), lines 342 and 395 to 426). The documentation says so in words:
  "the SDK validates every call against that `z.object(...)` schema before your handler runs"
  ([v2 guide](https://ts.sdk.modelcontextprotocol.io/v2/)).

| Closed | Open |
|---|---|
| `number`, `int`, `bigint`, `boolean`, `date`, `null`, also after `z.coerce` | `string` and its formats, `any`, `unknown`, `custom` |
| `enum`, `nativeEnum`, `literal` | `record`, `map`: the keys are free |
| `uuid`, `guid`, `string().uuid()`: the pattern is anchored and holds only hexadecimal digits and dashes ([zod 4.6.7](https://github.com/colinhacks/zod/blob/v4.6.7/packages/zod/src/v4/core/regexes.ts)) | anything followed by `transform`, `pipe`, `overwrite` or `catch`, or inside `preprocess` |
| `array`, `tuple`, `union`, `optional`, `nullable`, `default` when all their parts are closed | a schema that is not found |

`object` is judged field by field. The reader writes each schema as a pydantic model, the form
`types.py` already checks. A field the schema does not name stays a source.

**`setRequestHandler` checks nothing of this.** The low-level server validates the envelope of the
request, not the arguments against the schema of the tool
([1.32.3, `index.ts`](https://github.com/modelcontextprotocol/typescript-sdk/blob/1.32.3/src/server/index.ts), lines 229 to 238). All its arguments are sources, until the
code calls `Schema.parse` or `safeParse` itself. A TypeScript annotation proves nothing: it does not
exist when the program runs.

**Dangers.** `child_process` first: `exec`, `execSync`, `spawn`, `spawnSync`, `execFile`,
`execFileSync`. In 119 calls the function is imported by name 101 times, passed through `promisify`
17 times and renamed once. No call to `execa`, `zx` or `shelljs` was found: they are left out.
`spawn(p, [a], opts)` becomes the argument list `[p, a]`, judged by `argv.py` as in Python.

The second run on real code raised 8 errors, all false once read. They gave these rules:

- `get`, `all`, `run` and `each` are not dangers. They bind values to a prepared query. `Map.get`,
  `Promise.all` and `RegExp.exec` carry the same names. The first run, which had them, gave over
  300 errors.
- `prepare` and `exec` count only on an object that is a database by its import or its name.
- `ids.map(() => "?")` does not carry `ids`. A callback receives an element only if it reads it.
- `query({ text, values })` is judged on `text`. An object built elsewhere is a warning.
- `` sql`... ${x}` `` binds its values. Only the functions called `...Unsafe` and `raw` do not.

After these rules, the prototype gives 2 errors and 3 warnings on the 73 repositories that have a
candidate file. All 5 are false: a wrapper that receives `{ text, values }`, a loop over pairs of a
fixed column and an input, and three calls to an `execute` that is not a database. **These sets hold no true flaw that we know of, so they cannot tell the
precision of 0.4.0.** The last ticket measures it on repositories nobody has looked at.

**Protections.** `Number`, `parseInt`, `parseFloat`, `Boolean`, `.length`, comparisons and
arithmetic other than `+`. `JSON.stringify` and `encodeURIComponent` protect from nothing here.

## What makes 0.4.0 a success

1. The 40 flaws and the 40 safe programs of [acceptance-0.4.md](../acceptance-0.4.md) pass, and a second list, written by someone
   else and unseen by the implementer, gives at least 36 of 40 on each side.
2. At least 80 % of the errors are justified on a fresh sample (ticket T31), the reading of every
   error being written down. With fewer than 20 errors, we publish the count, not a percentage.
3. Time on the study, one process, on the machine of these measures (8 AMD EPYC cores): at most
   60 s for the 58 repositories that have a candidate file, at most 20 s for the slowest, at most 500 MB.
   The prototype takes 42 s, 18 s and 246 MB.
4. No change in the alerts on Python, and no slowdown above 5 %.
5. A scan without the extra gives the same alerts as 0.3.0.

## What 0.4.0 will not see

- A dangerous call more than two files away, or reached through an alias (`@/`) or another package
  of the monorepo.
- A tool declared by another framework, by `addTool`, by a loop over a list built elsewhere, or by a
  class with decorators. The report counts the tools it recognized, so the gap shows.
- MCP resources and prompts.
- `execa`, `zx`, `shelljs`, `cross-spawn`, `Bun.$`, `vm`, `fork`, and files or addresses chosen by
  the caller (path traversal, SSRF): there is no rule for these, in Python either.
- A value kept in an object shared by two functions, changed inside a callback, or sent by an event.
- Vue and Svelte files, and generated code.

And it will be wrong on: a check against a list of allowed values, a string with a strict `regex`,
SQL pieces assembled by a helper or in a loop over pairs, and tools made to run the SQL or the command they are given.

## Considered and rejected

- **Call Node.js or the TypeScript compiler**: exact types, but a second runtime to install, and
  the scanned folder could influence it (`tsconfig.json`, plugins).
- **Semgrep or CodeQL**: rejected in ADR-0009 for the same reasons.
- **Tree-sitter for Python too**: `ast` is exact and free.
- **One file only, as for Python**: see decision 3.
