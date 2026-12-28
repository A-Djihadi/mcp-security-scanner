"""False alarms seen on real repositories, and the true positives next to them.

Every silenced or lowered case is paired with a neighbour that must keep firing,
so a fix cannot pass by simply switching a rule off (ADR-0012).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcpsec import cli

WITNESSES = Path(__file__).resolve().parent / "fixtures" / "witnesses"

TOOL = "import os, shlex, subprocess, sys\nSHELL = ['bash', '-c']\n@mcp.tool()\ndef tool(host: str, items: list):\n"


def _scan(root: Path, out: Path) -> tuple[int, list[tuple[str, str, int, str]]]:
    code = cli.main(["scan", str(root), "--output", str(out)])
    results = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]
    return code, [
        (
            r["ruleId"],
            r["level"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"],
            r["message"]["text"],
        )
        for r in results
    ]


@pytest.fixture
def scan(tmp_path):
    """Write ``{relative path: text}`` under a repo and scan it."""

    def run(files: dict[str, str]):
        root = tmp_path / "repo"
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return _scan(root, tmp_path / "out.sarif")

    return run


def _ids(findings):
    return [(rule, level) for rule, level, _, _ in findings]


# --- Function returns: tainted only when the argument or the function is ------


def test_witness_constant_through_a_helper_is_silent(tmp_path):
    assert _scan(WITNESSES / "py_const", tmp_path / "o") == (0, [])


def test_witness_tool_parameter_still_fires(tmp_path):
    code, findings = _scan(WITNESSES / "py_tool", tmp_path / "o")
    assert code == 1
    assert _ids(findings) == [("FLOW-shell-injection", "error")]


HELPERS = """import os
def norm(p, suffix=""):
    return p.strip() + suffix
def outer(p):
    return norm(p)
def read(request):
    return request.params["x"]
def relay(request):
    return read(request)
def main(request):
    os.system({call})
@mcp.tool()
def tool(host: str):
    os.system({tool_call})
"""


@pytest.mark.parametrize(
    "call",
    ['norm("a")', 'norm(p="a")', 'norm(norm("a"))', 'outer("a")', 'outer(p=norm("a", suffix="b"))'],
)
def test_helper_called_with_constants_is_silent(scan, call):
    code, findings = scan({"m.py": HELPERS.format(call=call, tool_call='"ls"')})
    assert (code, findings) == (0, [])


@pytest.mark.parametrize(
    "call",
    ["norm(host)", 'norm("a", suffix=host)', "norm(norm(host))", "outer(p=norm(host))"],
)
def test_helper_called_with_tool_input_fires(scan, call):
    _, findings = scan({"m.py": HELPERS.format(call='"ls"', tool_call=call)})
    assert [(f[0], f[2]) for f in findings] == [("FLOW-shell-injection", 14)]


@pytest.mark.parametrize("call", ["read(request)", "relay(request)", "norm(relay(request))"])
def test_helper_that_reads_a_source_itself_fires(scan, call):
    _, findings = scan({"m.py": HELPERS.format(call=call, tool_call='"ls"')})
    assert [(f[0], f[2]) for f in findings] == [("FLOW-shell-injection", 11)]


# --- Shell, program choice, argument list -------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        'subprocess.run(["ping", "-c1", host])',
        'subprocess.run(["ping", host], shell=False)',
        'subprocess.check_output(("ping", *items))',
        'subprocess.run([sys.executable, "tool.py", host])',
        'cmd = ["ping", host]\n    subprocess.run(cmd)',
        'cmd = ["ping"]\n    cmd += [host]\n    subprocess.run(cmd)',
        'cmd = ["ping"] + items\n    subprocess.run(cmd)',
        'subprocess.run(["git", "-c", host, "status"])',
        'subprocess.run(["docker", "run", host])',
        'subprocess.run(["awk", "{print $1}", host])',
        'subprocess.run(["npx", "-y", "prettier@3.0.0", host])',
        'subprocess.run(["env", "A=1", "timeout", "5", "ping", host])',
    ],
)
def test_input_in_the_arguments_of_a_fixed_program_is_a_warning(scan, body):
    code, findings = scan({"m.py": TOOL + "    " + body + "\n"})
    assert code == 0
    assert _ids(findings) == [("FLOW-argument-injection", "warning")]
    assert "not a shell injection" in findings[0][3]


@pytest.mark.parametrize(
    "body",
    [
        'os.system(f"ping {host}")',
        'os.popen("ping " + host)',
        'subprocess.getoutput("ping " + host)',
        'subprocess.run(f"ping {host}", shell=True)',
        'subprocess.run(["ping", host], shell=True)',
        'subprocess.run(["ping", host], shell=bool(items))',
        'subprocess.run(["ping", host], **OPTIONS)',
        # The input picks the program.
        "subprocess.run(host)",
        "subprocess.run([host, '-v'])",
        "subprocess.run([*items, '-v'])",
        "subprocess.run(items)",
        'subprocess.run(["sudo", host])',
        'subprocess.run(["python3", host])',
        'subprocess.run(["ping", host], executable=host)',
        'cmd = ["ping", host]\n    cmd[0] = host\n    subprocess.run(cmd)',
        'cmd = ["ping", host]\n    cmd.insert(0, host)\n    subprocess.run(cmd)',
        'if items:\n        cmd = [host]\n    else:\n        cmd = ["ping", host]\n    subprocess.run(cmd)',
        # A shell or an interpreter started through the list.
        'subprocess.run(["bash", "-lc", host])',
        'subprocess.run(["env", "A=1", "/bin/sh", "-c", host])',
        'subprocess.run(["cmd.exe", "/c", host])',
        'subprocess.run(["python3", "-c", host])',
        'subprocess.run([sys.executable, "-c", host])',
        'subprocess.run(["docker", "exec", "box", "sh", "-c", host])',
        'subprocess.run(["ssh", "server", host])',
        'subprocess.run(["timeout", "5", host])',
        "subprocess.run(SHELL + [host])",
        'subprocess.run(["awk", host, "data.txt"])',
        'subprocess.run(["sed", "-n", "-e", host])',
        'subprocess.run(["osascript", "-e", host])',
        'subprocess.run(["find", ".", "-exec", host, ";"])',
        'subprocess.run(["npx", "-y", host])',
    ],
)
def test_shell_or_program_chosen_by_input_stays_an_error(scan, body):
    code, findings = scan({"m.py": TOOL + "    " + body + "\n"})
    assert code == 1
    assert _ids(findings) == [("FLOW-shell-injection", "error")]


def test_repeated_list_doubling_stays_fast_and_an_error(scan):
    body = '    cmd = ["ping", host]\n' + "    cmd = cmd + cmd\n" * 60 + "    subprocess.run(cmd)\n"
    _, findings = scan({"m.py": TOOL + body})
    assert _ids(findings) == [("FLOW-shell-injection", "error")]


# --- Flow findings in test code -----------------------------------------------

READS_REQUEST = "import os\ndef go(request):\n    os.system(request.params['x'])\n"


@pytest.mark.parametrize("path", ["tests/helper.py", "pkg/test_run.py", "pkg/run_test.py", "conftest.py"])
def test_flow_finding_in_test_code_is_a_note(scan, path):
    code, findings = scan({path: READS_REQUEST})
    assert code == 0
    assert _ids(findings) == [("FLOW-shell-injection", "note")]
    assert "test code" in findings[0][3]


@pytest.mark.parametrize("path", ["src/latest.py", "contest/run.py"])
def test_flow_finding_outside_tests_keeps_its_level(scan, path):
    assert _ids(scan({path: READS_REQUEST})[1]) == [("FLOW-shell-injection", "error")]


def test_tool_handler_under_a_tests_directory_keeps_its_level(scan):
    source = TOOL + "    os.system(host)\n"
    assert _ids(scan({"tests/server.py": source})[1]) == [("FLOW-shell-injection", "error")]


def test_scan_root_named_tests_does_not_lower_anything(tmp_path):
    root = tmp_path / "tests" / "repo"
    root.mkdir(parents=True)
    (root / "app.py").write_text(READS_REQUEST, encoding="utf-8")
    assert _ids(_scan(root, tmp_path / "o")[1]) == [("FLOW-shell-injection", "error")]


# --- Lock files ---------------------------------------------------------------

APP = '{"private": true, "dependencies": {"left": "^1.0.0"}}'
LEFT_LOCK = '{"packages": {"node_modules/left": {"version": "1.0.3"}}}'


@pytest.mark.parametrize(
    "files",
    [
        {"package.json": APP, "package-lock.json": LEFT_LOCK},
        {"packages/a/package.json": APP, "pnpm-lock.yaml": "packages:\n  left@1.0.3: {}\n"},
        {
            "pyproject.toml": '[project]\nname = "x"\ndependencies = ["my_dep>=1"]\n',
            "uv.lock": '[[package]]\nname = "my-dep"\n',
        },
    ],
)
def test_locked_dependency_is_a_note_that_names_the_lock_file(scan, files):
    _, findings = scan(files)
    assert _ids(findings) == [("DEP-unpinned", "note")]
    assert "lock" in findings[0][3]


@pytest.mark.parametrize(
    "files",
    [
        {"package.json": APP},
        {"package.json": APP, "package-lock.json": "{}"},  # does not lock this name
        {"package.json": APP, "uv.lock": 'name = "left"'},  # other ecosystem
        {"package.json": APP, "other/package-lock.json": LEFT_LOCK},  # not a parent
        {"requirements.txt": "left>=1\n", "uv.lock": 'name = "left"'},  # pip ignores it
    ],
)
def test_dependency_without_a_matching_lock_stays_a_warning(scan, files):
    assert _ids(scan(files)[1]) == [("DEP-unpinned", "warning")]


def test_lock_file_above_the_scan_root_is_ignored(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (tmp_path / "package-lock.json").write_text(LEFT_LOCK, encoding="utf-8")
    (root / "package.json").write_text(APP, encoding="utf-8")
    assert _ids(_scan(root, tmp_path / "o")[1]) == [("DEP-unpinned", "warning")]


def test_published_launcher_keeps_the_warning_despite_the_lock(scan):
    manifest = (
        '{"name": "srv", "version": "1.0.0", "bin": "cli.js",\n'
        ' "dependencies": {"left": "^1.0.0"},\n "devDependencies": {"right": "^1.0.0"}}'
    )
    _, findings = scan(
        {"package.json": manifest, "package-lock.json": '{"node_modules/left": 1, "node_modules/right": 1}'}
    )
    # npx resolves runtime ranges afresh, and never installs devDependencies.
    assert [(f[1], f[2]) for f in findings] == [("warning", 2), ("note", 3)]
    assert "npx" in findings[0][3]


def test_published_python_launcher_keeps_the_warning_despite_the_lock(scan):
    manifest = (
        '[project]\nname = "srv"\ndependencies = ["left>=1"]\n[project.scripts]\nsrv = "srv:main"\n'
    )
    _, findings = scan({"pyproject.toml": manifest, "uv.lock": 'name = "left"\n'})
    assert _ids(findings) == [("DEP-unpinned", "warning")]
    assert "uvx" in findings[0][3]


# --- Local packages -----------------------------------------------------------


@pytest.mark.parametrize("spec", ["workspace:*", "file:../a", "link:../a", "portal:../a", "catalog:", "catalog:dev"])
def test_local_npm_package_is_silent(scan, spec):
    assert scan({"package.json": json.dumps({"dependencies": {"a": spec}})})[1] == []


@pytest.mark.parametrize("spec", ["*", "git+https://example.com/a.git", "https://example.com/a.tgz", "npm:b@^1"])
def test_remote_npm_package_still_warns(scan, spec):
    findings = scan({"package.json": json.dumps({"dependencies": {"a": spec}})})[1]
    assert _ids(findings) == [("DEP-unpinned", "warning")]


# --- Placeholders in headers --------------------------------------------------


def _header(value: str) -> dict[str, str]:
    server = {"url": "https://example.com/mcp", "headers": {"Authorization": value}}
    return {"mcp.json": json.dumps({"mcpServers": {"s": server}})}


@pytest.mark.parametrize(
    "value",
    ["Bearer ${input:api-token}", "Bearer ${TOKEN:-}", "Bearer <YOUR_TOKEN>", "<your token>", "${env:TOKEN}"],
)
def test_template_header_value_is_not_a_secret(scan, value):
    assert scan(_header(value))[1] == []


@pytest.mark.parametrize(
    "value",
    [
        "Bearer abcdef123456",
        "Bearer ${TOKEN:-abcdef123456}",
        "Bearer <sk-" + "a" * 12 + ">",
        "Bearer sk-" + "a" * 12 + " ${SUFFIX}",
    ],
)
def test_real_header_value_next_to_a_template_is_still_a_secret(scan, value):
    assert _ids(scan(_header(value))[1]) == [("MCP-header-secret", "warning")]


# --- Remote servers -----------------------------------------------------------


def _remote(url: str) -> dict[str, str]:
    return {"mcp.json": json.dumps({"mcpServers": {"s": {"url": url}}})}


def test_missing_auth_header_is_worded_as_undeclared(scan):
    _, findings = scan(_remote("https://example.com/mcp"))
    assert _ids(findings) == [("MCP-remote-no-auth", "note")]
    assert "does not declare authentication" in findings[0][3]
    assert "OAuth" in findings[0][3]


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1:3333/mcp", "http://127.8.0.1/", "http://localhost:80/mcp", "http://app.localhost/", "http://[::1]:9/"],
)
def test_plain_http_to_this_machine_is_silent(scan, url):
    assert "MCP-insecure-transport" not in [f[0] for f in scan(_remote(url))[1]]


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/mcp",
        "http://localhost.example.com/",
        "http://127.0.0.1.example.com/",
        "http://127.0.0.1@example.com/",
        "http://example.com\\@127.0.0.1/",
        "http://192.168.1.10/mcp",
        "http://[bad/",
    ],
)
def test_plain_http_to_another_host_stays_an_error(scan, url):
    code, findings = scan(_remote(url))
    assert code == 1
    assert ("MCP-insecure-transport", "error") in _ids(findings)


@pytest.mark.parametrize("url", ["http://intranet/mcp", "http://home-assistant:8123/api", "http://MCP_GATEWAY/"])
def test_plain_http_to_a_name_without_a_domain_is_a_warning(scan, url):
    code, findings = scan(_remote(url))
    assert code == 0
    assert ("MCP-insecure-transport", "warning") in _ids(findings)
    assert "local network" in " ".join(f[3] for f in findings)


@pytest.mark.parametrize(
    "url",
    [
        "http://134744072/",  # 8.8.8.8 written as one number
        "http://0x08080808/",
        "http://[2001:db8::1]/",
        "http://intranet@example.com/",
        "http://example\u3002com/",  # clients read this mark as a dot
        "http:///mcp",
    ],
)
def test_plain_http_to_an_address_without_a_dot_stays_an_error(scan, url):
    assert ("MCP-insecure-transport", "error") in _ids(scan(_remote(url))[1])
