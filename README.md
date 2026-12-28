# mcp-security-scanner

[![CI](https://github.com/A-Djihadi/mcp-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/A-Djihadi/mcp-security-scanner/actions/workflows/ci.yml)

Static security scanner for MCP servers and AI agent skills.

Detects excessive permissions (unrestricted shell, unsanitized SQL), risky
dependencies, and malicious patterns. Emits SARIF v2.1.0 for CI integration.

## Install

Requires Python 3.13.

Install the published package from PyPI:

```bash
pip install mcp-skill-scanner
```

Opt into semantic detection with the `[semantic]` extra:

```bash
pip install mcp-skill-scanner[semantic]
```

Or install from source with [`uv`](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/A-Djihadi/mcp-security-scanner.git
cd mcp-security-scanner
uv sync
```

## Usage

```bash
# Read the report in the terminal
uv run mcpsec scan .

# Write SARIF to a file
uv run mcpsec scan . --output results.sarif

# Only error-level findings
uv run mcpsec scan . --severity error

# Only specific rules
uv run mcpsec scan . --rules MCP-shell-unrestricted,DEP-unpinned

# Exclude a rule
uv run mcpsec scan . --exclude-rule SKL-shell-execution

# Skip paths (globs, repeatable), e.g. to scan a repo that contains test fixtures
uv run mcpsec scan . --exclude tests/fixtures

# Network-backed rules (OSV.dev, PyPI/npm, reachability) -- opt-in
uv run mcpsec scan . --online
```

### Options

| Flag | Description |
|------|-------------|
| `--format sarif\|text` | Output format (default: `text` on a terminal, `sarif` in a pipe or with `--output`). |
| `--output FILE` | Write output to `FILE` instead of stdout. |
| `--severity error\|warning\|note` | Only report findings at/above this severity. |
| `--rules IDS` | Comma-separated rule IDs to run; all others are disabled. |
| `--exclude-rule IDS` | Comma-separated rule IDs to disable. |
| `--exclude GLOB` | Skip paths matching `GLOB` (relative to the scan root, matches parent directories too; repeatable). |
| `--online` | Enable network-backed rules (`DEP-known-vulnerability`, `DEP-outdated`, `DEP-unknown`, `MCP-unreachable`). Only `http(s)` is fetched; private, loopback and link-local addresses are never probed. What could not be checked is a note; a scan loses at most 5 minutes on hosts that do not answer. |
| `--fail-on error\|warning\|note` | Minimum severity that fails the scan (default `error`). |
| `--semantic` | Enable semantic malicious-intent detection via the local embedding model (requires the `[semantic]` extra). |

### Semantic detection (optional)

`--semantic` opts into embedding-based malicious-intent detection for skills
(`SKL-semantic-malicious`). It is **off by default**: the base install stays
PyYAML-only, and a default scan never loads the model runtime.

```bash
# Opt into the heavier install once:
uv sync --extra semantic   # or: pip install mcp-skill-scanner[semantic]

# Then scan with semantic detection enabled:
uv run mcpsec scan . --semantic
```

The default embedder is a small, CPU-only ONNX sentence-transformer:

- **Model:** `all-MiniLM-L6-v2` (ONNX export `Xenova/all-MiniLM-L6-v2`), Apache-2.0.
- **Pinned revision:** `751bff37182d3f1213fa05d7196b954e230abad9` (files verified by SHA-256).
- **Corpus:** a curated, versioned set of malicious-intent anchors
  (`src/mcpsec/corpus.py`, version `1`); the model revision and corpus version
  are recorded on every `SKL-semantic-malicious` finding for reproducibility.

**To verify:** the similarity threshold (default `0.85`) and the corpus anchor
coverage are calibrated against synthetic probes, not a production corpus; they
should be re-tuned against real-world skill data before relying on this rule as
a CI gate.

### What is read, and what is not

Every report ends with its coverage: the files read, the code no rule reads (by language),
the files that could not be read, and the number of MCP tools recognized. `No findings` is
printed only when everything was read. In SARIF, see `runs[0].properties.mcpsec.coverage`.

| Input | Rules |
|-------|-------|
| Python (`*.py`) | `FLOW-*`, from `request.params` and the parameters of MCP tools: functions decorated with `@….tool` or `@….call_tool`, or registered with `add_tool(f)` or `tool()(f)`. Also from the parameters of a resource address (`@….resource("log://{name}")`). A parameter whose validated type cannot hold a free text (number, date, `UUID`, `Enum` of the file) is trusted, and so is such a field of a pydantic model of the file |
| JavaScript, TypeScript, Go, Rust, other languages | none: listed as not analyzed |
| `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `mcpServers` in `package.json` | `MCP-*` |
| `server.json` (MCP registry manifest) | `MCP-*` on `remotes`, declared headers and package command lines; `DEP-*` on npm and PyPI packages |
| `smithery.yaml` | `MCP-*`, when the start command is literal |
| `SKILL.md` | `SKL-*` |
| `package.json`, `requirements.txt`, `pyproject.toml` | `DEP-*` |
| The same names in another case (`skill.md`) | none: listed as not analyzed |
| `node_modules`, virtual environments, caches, `.git` | skipped, not listed |
| `dist`, `build` | skipped, code and manifests listed as not analyzed |

Known limits of the Python analysis:

- Input is followed through the functions of one file. It is lost when it goes through another
  file, an attribute shared by two methods, or a table of handlers.
- Not recognized: a dangerous function under another name (`run = os.system`), a lambda called
  with the input, the arguments of an MCP prompt, and libraries outside the tables (`paramiko`, `pexpect`, `os.exec*`, `os.spawn*`).
- Reported although it may be safe: input checked against a list of allowed values, or quoted
  inside a helper function.
- A tool made to run the SQL or the command it receives is reported: the flow is real, and
  whether it is acceptable depends on who can call it.

See [ADR-0009](docs/adr/0009-taint-flow-analysis.md),
[ADR-0012](docs/adr/0012-fewer-false-alarms.md) and
[ADR-0013](docs/adr/0013-flow-inside-a-file.md).

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan completed; no findings at or above `--fail-on`. |
| 1 | Scan completed; one or more findings at or above `--fail-on`. |
| 2 | Internal error or bad arguments, or a file could not be read. The report is still written and names the file. |

A file that cannot be read never gives 0 or 1, whatever the findings: breaking the header of a
`SKILL.md` must not be a way around the gate. Use `--exclude` for files that are broken on purpose.

## Rules

| Rule ID | Level | Detects |
|---------|-------|---------|
| `MCP-shell-unrestricted` | error | Server `command` is a shell interpreter (`sh`, `bash`, `zsh`, `dash`, `ksh`, `fish`, `csh`, `powershell`, `pwsh`, `cmd`…), including behind a launcher (`env bash`, `sudo sh`). |
| `MCP-allow-all` | error | `args` contains `--allow-all` / `--allow-everything` / `-A`. |
| `MCP-broad-network` | error | `--allow-net` with no host restriction (bare flag or empty value). |
| `MCP-inline-code` | warning | Interpreter runs code passed on the command line (`python -c`, `node -e`, `ruby -e`, `perl -e`, `php -r`). |
| `MCP-insecure-transport` | error | Remote MCP server uses plaintext `http://` (this machine excepted). A warning when the host has no domain (`http://intranet/`). |
| `MCP-header-secret` | warning | A secret is stored inline in a remote server's `headers`. Placeholders such as `${input:token}` or `<YOUR_TOKEN>` are ignored. |
| `MCP-remote-no-auth` | note | The configuration of a remote server declares no authentication. To verify, not a flaw: OAuth needs no declaration. |
| `MCP-parse-ambiguous` | note | Server command cannot be statically resolved from the config. |
| `MCP-unreachable` | note | Remote endpoint refused the connection (`--online`). |
| `FLOW-shell-injection` | error | Tainted MCP tool input reaches a shell, or picks the program or code to run (Python taint analysis). |
| `FLOW-argument-injection` | warning | Tainted input is an argument of a fixed program started without a shell. |
| `FLOW-sql-injection` | error | Tainted input reaches a SQL query sink. A warning when nothing shows that the object is a database. |
| `FLOW-code-eval` | warning | Tainted input reaches `eval` / `exec` / `compile`. |
| `MCP-broad-filesystem` | warning | `--allow-read` / `--allow-write` at a root-level path (`/`, `~`, `C:\`, `C:/`) or with no path. |
| `SKL-shell-execution` | warning | Skill body invokes a shell with interpolated input (f-string / concatenation). |
| `SKL-remote-code-exec` | error | Skill body pipes remote content to a shell (`curl … \| sh`, `wget … \| bash`, `eval(fetch(…))`). |
| `SKL-obfuscated-command` | warning | Shell command decodes a `base64` payload (`base64 -d` / `--decode`). |
| `SKL-sql-concatenation` | error | SQL built by string concatenation/interpolation; parameterized `?` queries do not trigger. |
| `DEP-unpinned` | warning | A direct dependency whose version spec is unpinned (`*`, `latest`, `^`, `~`, empty). A note when a lock file fixes it, unless the package is meant for `npx` or `uvx`. |
| `DEP-known-vulnerability` | error | Declared version has a known vulnerability in OSV.dev (`--online`). One alert per flaw, also in GitHub code scanning, with all its numbers (GHSA, CVE, PYSEC) and the severity given by the advisory (`HIGH`). The CVSS vector is in `properties.cvss`. |
| `DEP-outdated` | warning | Declared version is behind the latest published one (`--online`). |
| `DEP-unknown` | warning | Name closely resembles a popular package, a typosquat signal (`--online`). |
| `SKL-semantic-malicious` | warning | Skill prose is semantically similar to a known-malicious reference (opt-in via `--semantic`). |

`FLOW-*` findings in test code are notes, except inside an MCP tool handler
([ADR-0012](docs/adr/0012-fewer-false-alarms.md)).

URLs are shown without user information, parameter values and fragment
(`https://host/mcp?api_key=***`), so a report does not repeat a secret written in one. A secret in
the path of a URL is not recognized.

## LLM triage (optional)

`mcpsec triage` runs the same scan, then explains each finding and proposes a fix with a
**local** model (Ollama). It is advisory: findings, levels and the exit code are never
changed by the model (2 when a file could not be read) ([ADR-0011](docs/adr/0011-llm-triage-advisory.md)).

```bash
uv sync --extra agent                 # LangGraph + Langfuse
ollama pull qwen2.5-coder:3b
uv run mcpsec triage . --exclude tests/fixtures                 # text report
uv run mcpsec triage . --format sarif --output triage.sarif     # SARIF + properties.triage
```

How it works: a LangGraph graph fans out one branch per finding (`Send`); each branch loads
the file excerpt, asks the model for `explanation`, `fix` and `evidence`, and keeps the answer
only if the evidence line really exists in the file (one stricter retry, then a rule-based
explanation). The excerpt is passed as untrusted data, so instructions hidden in a scanned
skill cannot change the result. Set `LANGFUSE_BASE_URL`, `LANGFUSE_PUBLIC_KEY` and
`LANGFUSE_SECRET_KEY` to trace every node, model call (tokens) and `grounded` score in a
self-hosted Langfuse.

## CI integration

The scanner is deterministic and offline, so it fits a CI gate. This repository
ships its own GitHub Actions workflow —
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) — which lints (ruff), runs the
test suite, **scans this repository with mcpsec itself** and uploads the SARIF to the
Security tab, and runs a gitleaks secrets scan on every push and pull request.

To gate another project on `mcpsec` (actions pinned by commit SHA, as in this repo):

```yaml
jobs:
  mcpsec:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write          # required to upload SARIF
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@68559e99cc807c1eb7e9238fd43a15bba460eec2 # v10.3.3
      - name: Scan for risky MCP configs and skills
        run: uvx --from git+https://github.com/A-Djihadi/mcp-security-scanner mcpsec scan . --output results.sarif
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@9b3254085494b55a0f7c4c2b3d2d52cc712ce370 # v4.39.1
        with:
          sarif_file: results.sarif
```

`uvx --from git+…` installs mcpsec in an isolated environment (pin it with `@<tag or sha>`
in real use); `uv run mcpsec` only works inside this repository.

The default `--fail-on error` makes `mcpsec` exit non-zero when an error-level
finding exists, which blocks the build.

## License

[MIT](LICENSE) © 2026 Djihadi Ahamdy.
