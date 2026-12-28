# Tickets for 0.4.0: flow rules on JavaScript and TypeScript

This splits T23. Read [ADR-0014](adr/0014-javascript-and-typescript.md) first: it holds the
decisions, the measures and the limits. The cases F01 to F40 and S01 to S40 are in
[acceptance-0.4.md](acceptance-0.4.md).

```
T25 ─┬─▶ T26 ──────────┐
     ├─▶ T27 ─┬─▶ T29 ─┼─▶ T31
     ├─▶ T28 ─┘        │
     └─▶ T30 ──────────┘
```

Start after `fix/interrupted-blocks` is merged: T25 and T29 touch the same functions.

**Rules for every ticket.** The tests are written first and seen failing. The cases of the ticket and of all earlier
ones pass. A case is never edited to pass; if one is wrong, say so in the pull request. Nothing in a
test, a comment or a commit names a scanned repository. `uv run pytest` and `uv run ruff check src
tests` are green, and `tests/test_taint.py` and `tests/test_flow_engine.py` are unchanged.

---

## T25: a tool that builds a command, in one file (L)

**Blocked by:** `fix/interrupted-blocks`.

**What to build.** With `pip install mcp-skill-scanner[js]`, scanning a server written with
`registerTool` or `tool` reports a command built from the input of the tool, when all of it is in
one file. This is the most common way to declare a tool (702 of the 714 direct calls measured).

- Extra `js` in `pyproject.toml`, versions as in ADR-0014. `uv.lock` follows. CI: the `test` job
  installs `--extra js`; a second job runs the tests without any extra.
- `names.py`: a `Catalog` (sinks, protections, database modules and words) given to `Names`.
  `walker.py` reads its tables from there. First commit, no change of behavior.
- `taint/javascript/reader.py`: one file to `ast` nodes. `taint/javascript/__init__.py`:
  `analyze_javascript(sources, entries)`.
- `TargetKind.JAVASCRIPT_PROGRAM = "javascript_program"`, payload `sources`, `entries`, `tests`
  (paths of test code), `tools` (number recognized). In this ticket a group is one file.
- `TaintFinding.path`; `rules/taint.py` uses it for the location, and for the "test code" level.
- `is_test_path` knows `*.test.*`, `*.spec.*` and `__tests__/` for these suffixes.
- `discovery.py`, `coverage.py`: generated files, partly read files, `.d.ts`, and the sentence "no
  MCP tool was recognized" for JavaScript and TypeScript too.

**Acceptance criteria**

- [ ] `tests/test_js_acceptance.py` reads `docs/acceptance-0.4.md` and runs each block through
      `mcpsec scan`. Cases of later tickets are `xfail(strict=True)`, with their ticket as reason.
- [ ] F01 to F09, F35, F36 are found, with rule, level, and the line of the dangerous call.
- [ ] S01 to S10 give no `FLOW-*` finding.
- [ ] Without the extra: same SARIF as 0.3.0 for a folder of `.ts` files, apart from the version. The
      text report adds one line naming `mcp-skill-scanner[js]`. `tree_sitter` is never imported.
- [ ] A file cut in the middle: the flaw before the cut is reported, the file is listed as partly
      read, exit code 2. A file whose only error is `typeof import("x")` is listed as read.
- [ ] A file of 1.1 MB and a file with a line of 5,000 bytes are listed as generated and not parsed.
- [ ] 1,200 small functions in one file: under 3 s. An expression nested 5,000 levels deep: the file
      is listed as not read, the other files are still analyzed.
- [ ] No node object appears twice in a lowered tree, on every case of the acceptance list.

## T26: every way to name and start a program (M)

**Blocked by:** T25.

**What to build.** `import * as cp`, a default import, `exec as start`, `require`, `promisify` in
one or two steps. `spawn` and `execFile` with their list, their options, or both: the call becomes
the argument list `argv.py` already judges.

**Acceptance criteria**

- [ ] F10 to F20 are found. F20 is a warning, `FLOW-argument-injection`.
- [ ] S11 to S14 give nothing.
- [ ] `spawn(p, args, options)` where `options` is not written in the file and `args` holds input: an
      error, because it may hide `shell: true`, as `**options` does in Python.
- [ ] A local variable or parameter named `exec` hides the import inside its own block only.
- [ ] The message names the call as written in the code (`run`), and the function behind it (`exec`).

## T27: believe the types that zod checks (M)

**Blocked by:** T25.

**What to build.** The schema given to `registerTool` or `tool` decides which fields are input. The
reader writes it as a pydantic model, and `types.py` does the rest.

**Acceptance criteria**

- [ ] F30, F31 are found. S15 to S25 give nothing.
- [ ] One test per line of the table "Closed / Open" of ADR-0014, both columns.
- [ ] `z.number().transform(f)`, `z.preprocess(f, z.number())` and `z.number().catch(f)` are open.
- [ ] A field absent from the schema (`args.other`) is a source.
- [ ] A schema imported from a package is not found: every field is a source.
- [ ] The UUID pattern of zod 3 is read in its source and cited in the pull request. If it is not
      anchored, `uuid` is closed for `z.uuid()` only.

## T28: SQL, and code run from text (M)

**Blocked by:** T25.

**What to build.** `query`, `execute`, `prepare`, `exec` on a database; `raw`, `unsafe`,
`$queryRawUnsafe`, `$executeRawUnsafe`; `eval` and `new Function`. The rules of ADR-0014, decision 4,
which each come from a false alert on real code.

**Acceptance criteria**

- [ ] F21 to F29 are found. F28 and F29 are warnings. S26 to S36 give nothing.
- [ ] An object built in another function and given to `pool.query` is a warning, not an error.
- [ ] `xs.map((x) => x)` still carries `xs`; `xs.map(() => "?")` and `` xs.map((_, i) => `$${i}`) ``
      do not.
- [ ] `JSON.stringify(x)` and `encodeURIComponent(x)` inside a query stay errors.

## T29: low-level servers, tables of handlers, classes (M)

**Blocked by:** T27, T28.

**What to build.** `setRequestHandler(CallToolRequestSchema, …)` and `setRequestHandler("tools/call",
…)`, with `switch`, `if`, or an object of handlers. Methods of a class. A handler inside a
wrapper. `Schema.parse(x)` and `(await Schema.safeParse(x)).data` give a value checked by `Schema`.

**Acceptance criteria**

- [ ] F32, F33, F34, F37 are found. S37, S38 give nothing.
- [ ] A `case` without `break` passes its variables to the next one. A `break` inside an `if` inside
      a `case` leaves the `switch`, not the loop around it. One flaw and one safe program for each.
- [ ] A `switch` of 200 cases over 200 variables: no node is visited more than four times.
- [ ] `setRequestHandler` for any other request is not a tool.
- [ ] The number of tools in the report counts each `case` or key with a literal name once.

## T30: follow the input into the files a tool imports (L)

**Blocked by:** T25. **0.4.0 does not ship without it**: in the study, 1 dangerous call out of the
270 linked to a tool is in the file that declares the tool.

**What to build.** `taint/javascript/link.py`, a pure function from paths and texts to groups. Relative
imports, two steps, as in ADR-0014, decision 3. The files are read by the parser, never by a rule.

**Acceptance criteria**

- [ ] F38, F39, F40 are found, and the alert is in the file of the dangerous call. S39, S40 give
      nothing.
- [ ] Two tools of two files that reach the same call give one alert.
- [ ] Two files with functions and variables of the same name do not mix.
- [ ] Files that import each other: the analysis ends, same result in any order of the files.
- [ ] `import type` and a path that leaves the scanned folder (`../../x`) are not followed. Neither is a
      symbolic link that points outside.
- [ ] A flaw three imports away is not reported, and a test says it is a known limit.
- [ ] Above 4 MB of linked text, or when the budget runs out, each entry file is read alone and
      the report says that imports were not followed.
- [ ] A linked file that cannot be read is listed, and the others are still analyzed.

## T31: measure on servers nobody has read, then document (M)

**Blocked by:** T26, T29, T30.

**What to build.** The proof, and the words of the release.

- Sample: the 40 public repositories with the most stars on GitHub, topic `mcp-server`, language
  TypeScript, without the two sets of ADR-0014 and without SDKs. The list and the commits are frozen
  *before* the first scan. Cloned, never installed or run. It stays private.
- Every error is read and classed: justified, doubtful, false. With fewer than 20 errors, add
  the next 40, up to 120 repositories. Doubtful counts as not justified.
- The other way: 40 shell or SQL calls not reported, drawn at random with a written seed.

**Acceptance criteria**

- [ ] The five points "What makes 0.4.0 a success" of ADR-0014, each with the command and its output.
- [ ] If the 80 % is missed, the causes are fixed **once**, then measured on 40 other repositories. Both
      numbers are published.
- [ ] README: table of inputs, the `js` extra, what is not seen. CHANGELOG, `docs/domain-model.md`
      (new target), GLOSSARY ("Entry file", "Linked file").
- [ ] The version is 0.4.0. The tag and the publication wait for the owner.
