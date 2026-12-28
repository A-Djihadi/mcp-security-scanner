# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) — versioning: [SemVer](https://semver.org/).

## [0.3.0] - Unreleased
### Added
- Coverage in every report: files read, code no rule reads (by language), files that could not
  be read, MCP tools recognized. `No findings` is printed only when everything was read. SARIF:
  `runs[0].properties.mcpsec.coverage` and `runs[0].invocations`.
- `server.json` (MCP registry manifest): `remotes`, declared headers, `packages`.
- `FLOW-*`: `@server.call_tool()` handlers, `from subprocess import run`, import aliases, `match`
  statements and `await` expressions.
- `FLOW-argument-injection` (warning): tool input placed in the argument list of a fixed
  program, without a shell. It was reported as `FLOW-shell-injection` (error).
- `FLOW-*` follow input into the functions, methods and inner functions of the same file, into
  lists and dictionaries (`append`, `update`, `d[k] = x`), and wherever a call sits: comparison,
  comprehension, `while`, `yield`, `except*` (ADR-0013).
- `FLOW-*`: tools registered with `add_tool(f)` or `tool()(f)`; `args=` and other named
  arguments; `asyncio.create_subprocess_*`; functions run by `to_thread`, `run_in_executor`,
  `submit` or `partial`; `executescript`, `read_sql`, `execute_query`; SQLAlchemy `text()`.

### Changed
- `scan` prints text when the output is a terminal. In a pipe or with `--output`, SARIF stays the
  default.
- `MCP-insecure-transport`: a warning when the host has no domain (`http://intranet/`).
- `FLOW-sql-injection`: a warning when `execute()` is called on an object that nothing shows to be
  a database.
- A file that cannot be read no longer stops the scan. The report is written and names it, and
  the exit code stays 2. This now includes Python files that do not compile, which were
  skipped silently. The body of a `SKILL.md` with a broken header is still checked.

### Fixed
- `FLOW-*`: a protection counts against its own danger only. `html.escape` no longer hides a shell
  or SQL injection, nor `shlex.quote` a SQL injection.
- `FLOW-*`: silent for `int()`, `float()`, `len()`, `uuid.UUID()`, for tool parameters that FastMCP
  validates as numbers or listed values, for queries built with SQLAlchemy, and for `.params` of
  an object that is not a request.
- Each Python file is analyzed once, not once per rule, and in time proportional to its size.
- `server.json` without a name is read.
- A name that cannot be encoded no longer stops the scan or the text report.
- An unexpected exception exits with code 2, not 1 ("findings present").
- SARIF declares the installed version instead of 0.1.0.
- `FLOW-*`: functions sharing a name in one file are all analyzed, not only the last one.
- `FLOW-*`: a function returning its parameter no longer taints calls made with safe
  values. A call is tainted by its arguments, or by a function that reads a source.
- `FLOW-*`: findings in test code are notes, except inside an MCP tool handler.
- `DEP-unpinned`: a note when a lock file fixes the version, unless the package is meant to
  be started with `npx` or `uvx`; silent for `workspace:`, `file:`, `link:`, `portal:` and
  `catalog:`.
- `MCP-header-secret`: `${input:x}`, `${env:X}`, `${X:-}` and `<YOUR_TOKEN>` are not secrets. A
  known token format next to a placeholder is now reported.
- `MCP-insecure-transport`: silent for loopback addresses; a malformed URL no longer stops the scan.
- `MCP-remote-no-auth`: the message says that authentication is not declared, not that it is missing.

## [0.2.0] - 2026-11-09
### Added
- `mcpsec triage`: advisory LLM explanation and fix for each finding, orchestrated with
  LangGraph (`Send` fan-out, per-finding subgraph, grounding guardrail, rules fallback),
  traced in self-hosted Langfuse; optional `agent` extra (ADR-0011).
- `MCP-inline-code` (warning): `python -c`, `node -e`, `ruby -e`, `perl -e`, `php -r`.
- `scan --exclude GLOB` to skip paths (fixtures, virtualenvs).
- CI: ruff lint (pinned, fixtures excluded), self-scan with SARIF upload, CodeQL, Dependabot
  (actions + uv); `SECURITY.md`.
- README: the 12 rules added in phase 2 (`FLOW-*`, remote MCP, online `DEP-*`) and `--online`.

### Security
- `--online`: the HTTP client fetched any URL scheme taken from a scanned config. A hostile
  `mcp.json` could make the scanner open local files (`file:///…`, or `file:///dev/zero`
  to exhaust memory) or probe internal services and cloud metadata (`169.254.169.254`)
  from CI. Now: `http(s)` only, response bodies capped at 10 MiB, and the reachability
  probe refuses loopback, private, link-local and unresolvable hosts.

### Fixed
- `MCP-shell-unrestricted` missed `dash`, `ash`, `ksh`, `mksh`, `fish`, `csh`, `tcsh` and
  shells started through a launcher (`env bash -c …`, `sudo sh`).
- `MCP-broad-network` missed `--allow-net=` with an empty value.
- README CI example: `uv run` does not work outside this repo (now `uvx --from git+…`),
  missing `security-events: write`, actions now pinned by SHA.

## [0.1.0]
### Added
- Deterministic scanner MVP: MCP configs, skills, dependency manifests; 9 rules; SARIF 2.1.0.
