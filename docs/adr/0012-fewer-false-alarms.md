# ADR-0012: Fewer false alarms — taint from arguments, argument lists, repository context

**Status:** accepted, amended by [ADR-0013](0013-flow-inside-a-file.md), which follows the first
three misses listed below. Amends [ADR-0009](0009-taint-flow-analysis.md).

## Context

The scanner was run on a set of public MCP repositories and every error in the main
sample was read in the code. All of them were false. Two causes explained the flow errors:

1. A function returning its own parameter was recorded as *returning taint*, so
   `norm("constant")` was as dangerous as `norm(user_input)`.
2. `subprocess.run(["git", "init", folder])` was reported as a shell injection. No
   shell starts there.

Dependency, header and transport rules also reported facts that are true of one file
but wrong once the rest of the repository, or the meaning of the value, is considered.

## Decision

**Function returns.** A call is tainted when one of its arguments is tainted (positional
or named), or when the called function reads a source itself, directly or through another
function. The analysis of a function body starts with clean parameters. ADR-0009's rule
that any call with a tainted argument is tainted is unchanged.

**Shell or argument list.** `FLOW-shell-injection` (error) keeps `os.system`, `os.popen`,
`getoutput`, any `subprocess` call that may use a shell, and any call where the input picks
the program or the code: `[tainted, ...]`, `["bash", "-c", tainted]`, `["python", tainted]`,
`["npx", tainted]`, `["ssh", host, tainted]`. Input placed after a program it does not choose becomes a new
rule, `FLOW-argument-injection` (warning). The lower level needs proof: a non-literal
`shell=`, `**options`, `executable=`, or a list the analysis cannot follow stays an error.

**Repository context.** `context.py` answers two questions the rules cannot, since a rule
sees one target (ADR-0002). It reads nothing above the scan root.

- *Test code* (`tests/`, `test_*.py`, `*_test.py`, `conftest.py`): flow findings become
  notes, except inside an MCP tool handler, so that moving a server under `tests/` does
  not hide it.
- *Lock files*: a dependency named in the nearest lock file of its ecosystem becomes a
  note. It stays a warning when the package declares a command (`bin`, `[project.scripts]`)
  and is not marked private: `npx` and `uvx` do not read the author's lock file.

**Configuration values.** `workspace:`, `file:`, `link:`, `portal:` and `catalog:` specs are
not reported. `${input:x}`, `${env:X}`, `${X:-}` and `<YOUR_TOKEN>` are not secrets, but a
known token format next to them, or a non-empty default, still is. Plain HTTP to a loopback
address is not reported. `MCP-remote-no-auth` now says what it knows: the configuration
declares no authentication.

## What we accept to miss

- A handler the analysis does not recognize as an MCP tool, whose parameter goes through a
  helper into a sink. The old heuristic caught it by accident, along with every safe call.
- A sink inside a helper that receives tool input as a parameter (already missed before).
- `cmd.append(tainted)` on a clean list (already missed before).
- Interpreters and launchers are a fixed list (`argv.py`). A program outside it is assumed
  not to run its arguments as code.
- Option injection is only a warning, although some programs run commands from an option
  (`git -c core.sshCommand=...`).
- A flow in test code that a CI job runs on untrusted input is only a note.
- A lock file is matched by package name. Its content and integrity hashes are not checked.
- `0.0.0.0` is not treated as this machine and stays an error.

## Considered options

- **Drop taint through returns altogether** — rejected: it also loses
  `run(build(user_input))`, which is a real injection.
- **Taint a call only if the tainted argument reaches the return value** — rejected: the
  analysis does not follow every mutation, so it would miss real flows through helpers.
- **Ignore test directories** — rejected: silence would hide a server placed there.
