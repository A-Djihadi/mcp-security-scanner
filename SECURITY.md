# Security policy

## Reporting a vulnerability

**Do not disclose security issues in a public issue or pull request.**

Use GitHub private vulnerability reporting: **Security** tab > **Report a vulnerability**.

Target timeline: acknowledgement within 7 days, a fix or mitigation plan within 30 days.
Once fixed, a GitHub Security Advisory (and a CVE when relevant) is published.

## Supported versions

Early development: only `main` receives fixes.

## What mcpsec guarantees (and does not)

- `mcpsec scan` is **static and offline by default**: it reads configuration, skill and
  source files and never executes them. `--online` is opt-in: it only fetches `http(s)`
  URLs, caps response sizes, and never probes loopback, private or link-local addresses
  taken from a scanned file, including an IPv4 address embedded in a known IPv6 form. An
  operator-specific NAT64 prefix cannot be recognized. The reachability probe does not follow
  redirects and connects only to the address it has checked. Exception: when an HTTP(S) proxy
  is configured in the environment, the proxy resolves the host itself, so it must enforce its
  own egress rules.
- URLs read in a scanned file are displayed **without user information, parameter values and
  fragment**, in reports, in error messages and in what `triage` sends to the model. Limits: a
  secret placed in the path of a URL (`https://host/<key>/mcp`) looks like any other path and is
  shown, and so is a parameter name.
- An `--online` scan loses at most 5 minutes on requests that fail, and does not insist on a host
  that failed twice in a row. What could not be checked is a note in the report, and so is
  an answer of OSV.dev that does not cover every dependency asked about, or that names a
  vulnerability without a record.
- The types of tool and resource parameters are believed when the framework checks them before
  the call (ADR-0013). Any object with a
  `tool` or `resource` decorator is taken for FastMCP.
- The flow rules assume that a `try` block or a `with contextlib.suppress(...)` may stop at any
  statement. Another context manager that absorbs exceptions is not recognized: a value that only
  reaches a dangerous call because such a block was interrupted is missed (ADR-0013).
- Inner functions are followed with limits: one only knows the last value of a variable of the
  function around it (`a = name`, then `a = inner()` where `inner` returns `a`, is missed), and what
  it adds to an object without `nonlocal` (`items.append(p)`) is not seen outside (ADR-0013).
- Detection is **signature-based** (see the rule table in the README). A clean scan is not a
  proof of safety: obfuscated or novel patterns can be missed. Please report false negatives
  through the private channel above when they reveal a bypass.
- `mcpsec triage` (optional `agent` extra) sends finding context to a **local** model
  (Ollama). Its output is advisory only: it never changes a finding, its level or the exit
  code, and scanned files are treated as untrusted input (prompt injection).
