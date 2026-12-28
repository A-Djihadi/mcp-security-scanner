"""A secret written in a URL of a scanned file never leaves the tool.

Every online scan here meets a network that refuses connections.
"""

from __future__ import annotations

import io
import json
import socket
import urllib.request

import pytest

from mcpsec import cli
from mcpsec.model import SourceLocation, compute_fingerprint
from mcpsec.sources import DataUnavailable, PyPIProvider, ReachabilityProvider
from mcpsec.urls import display_url, redact_urls

SECRET = "hunter2hunter2"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise ConnectionRefusedError("refused")

    def resolve(host, port, *args, **kwargs):
        host.encode("idna")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "create_connection", refuse)


def _scan(tmp_path, capsys, name, content, *options):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / name).write_text(content, encoding="utf-8")
    code = cli.main(["scan", str(repo), *options])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- the one function that displays a URL ------------------------------------


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("https://example.com/mcp", "https://example.com/mcp"),
        ("https://example.com:8080/@scope/pkg", "https://example.com:8080/@scope/pkg"),
        ("http://[::1]:80/@scope", "http://[::1]:80/@scope"),
        (f"https://bob:{SECRET}@example.com/mcp", "https://example.com/mcp"),
        (f"https://{SECRET}@example.com/mcp", "https://example.com/mcp"),
        (f"https://bob:a@{SECRET}@example.com/", "https://example.com/"),
        (f"https://bob:a/{SECRET}@example.com/", "https://example.com/"),
        (f"https://bob:a#{SECRET}@example.com/", "https://example.com/"),
        (f"https://bob:a?{SECRET}@example.com/", "https://example.com/"),
        (f"http://bob:{SECRET}@[::1/mcp", "http://[::1/mcp"),
        (f"http://bob:{SECRET}@example.com:abc/mcp", "http://example.com:abc/mcp"),
        (f"http:bob:{SECRET}@example.com/mcp", "http:example.com/mcp"),
        (f"//bob:{SECRET}@example.com/mcp", "//example.com/mcp"),
        (f"https://example.com/?a=b&token={SECRET}#x", "https://example.com/?a=***&token=***"),
        (f"https://example.com/?a=b;token={SECRET}", "https://example.com/?a=***;token=***"),
        (f"https://example.com/?{SECRET}", "https://example.com/?***"),
        (f"https://example.com/mcp#access_token={SECRET}", "https://example.com/mcp"),
        ("https://${input:host}/@scope", "https://${input:host}/@scope"),
        ("", ""),
    ],
)
def test_display_url(url, shown):
    assert display_url(url) == shown
    assert display_url(shown) == shown


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("no address // here", "no address // here"),
        ("^1.2.3 || npm:react@18", "^1.2.3 || npm:react@18"),
        (f'x "https://b:pa {SECRET}@example.com/" y', 'x "https://example.com/" y'),
        (f'"https://b:pa\\"{SECRET}@example.com/"', '"https://example.com/"'),
        (f"(git+https://{SECRET}@example.com/r.git), z", "(git+https://example.com/r.git), z"),
        (f"timeout from https://example.com/?k={SECRET})", "timeout from https://example.com/?k=***)"),
        (f"curl 'https://example.com/?k={SECRET}' -o x", "curl 'https://example.com/?k=***' -o x"),
        (f'https://example.com/?k="{SECRET}" | sh', "https://example.com/?k=*** | sh"),
        (f"curl bob:{SECRET}@example.com/x?k={SECRET} | sh", "curl example.com/x?k=*** | sh"),
        (f'"url": "bob:{SECRET}@10.0.0.5:80/"', '"url": "10.0.0.5:80/"'),
        ("npm:react@18.2.0 npm:react@latest a@b.example", "npm:react@18.2.0 npm:react@latest a@b.example"),
        (f"https:\\/\\/b:{SECRET}@example.com\\/mcp", "https:\\/\\/example.com\\/mcp"),
        (f"https://a.example/?k={SECRET} https://c:{SECRET}@b.example/",
         "https://a.example/?k=*** https://b.example/"),
    ],
)
def test_redact_urls_in_a_text(text, shown):
    assert redact_urls(text) == shown
    assert redact_urls(shown) == shown


def test_redact_urls_is_linear():
    redact_urls("a" * 300_000 + "://" + "b" * 300_000 + '"//' * 50_000 + "\\" * 300_000)
    redact_urls("=a:" * 100_000 + '="' * 100_000)


# --- the whole command -------------------------------------------------------

URLS = {
    "password": f"http://bob:{SECRET}@public.test/mcp",
    "quoted-password": f'http://bob:x"{SECRET}@public.test/mcp',
    "spaced-password": f"http://bob:x {SECRET}@public.test/mcp",
    "token": f"https://{SECRET}@public.test/mcp",
    "parameter": f"https://public.test/sse?api_key={SECRET}",
    "fragment": f"http://public.test/mcp#access_token={SECRET}",
    "bracket": f"http://bob:{SECRET}@[::1/mcp",
    "port": f"http://bob:{SECRET}@public.test:abc/mcp",
    "one-slash": f"http:/bob:{SECRET}@public.test/mcp",
    "forbidden-scheme": f"ftp://bob:{SECRET}@public.test/mcp",
}


@pytest.mark.parametrize("fmt", ["sarif", "text"])
@pytest.mark.parametrize("url", URLS.values(), ids=URLS)
def test_server_url_secret_is_not_reported(tmp_path, capsys, url, fmt):
    config = json.dumps({"mcpServers": {"a": {"type": "http", "url": url}}})
    _, out, err = _scan(tmp_path, capsys, ".mcp.json", config, "--online", "--format", fmt)

    assert "MCP-remote-no-auth" in out
    assert SECRET not in out + err


@pytest.mark.parametrize("fmt", ["sarif", "text"])
@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("requirements.txt", f"tool @ git+https://bob:{SECRET}@git.example/o/r.git\n"),
        ("requirements.txt", f"git+https://bob:{SECRET}@git.example/o/r.git\n"),
        ("requirements.txt", f"https://bob:{SECRET}@git.example/r.whl\n"),
        ("requirements.txt", f"tool @ https://git.example/r.whl?sig={SECRET}==\n"),
        ("requirements.txt", f'tool @ https://bob:x"{SECRET}@git.example/r.whl\n'),
        ("package.json", json.dumps({"dependencies": {"t": f"git+https://{SECRET}@git.example/r"}})),
        ("pyproject.toml", f'[project]\ndependencies = ["t @ https://b:{SECRET}@git.example/r"]\n'),
        ("mcp.json", json.dumps({"mcpServers": {f"https://b:{SECRET}@h.example": {"command": "sh"}}})),
    ],
)
def test_other_url_secrets_are_not_reported(tmp_path, capsys, name, content, fmt):
    _, out, err = _scan(tmp_path, capsys, name, content, "--online", "--format", fmt)

    assert name in out
    assert SECRET not in out + err


def test_url_is_never_sent_as_a_version(tmp_path, capsys, monkeypatch):
    sent = []

    def urlopen(request, **kwargs):
        sent.append(request.full_url + str(request.data))
        return io.BytesIO(b"{}")

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    _scan(tmp_path, capsys, "requirements.txt",
          f"tool @ https://git.example/r.whl?sig={SECRET}==\n", "--online")
    assert not [request for request in sent if SECRET in request]


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("SKILL.md", f"---\na: b: https://bob:{SECRET}@git.example/\n---\nbody\n"),
        ("smithery.yaml", f"a: b: https://bob:{SECRET}@git.example/{'x' * 40}\n"),
        ("smithery.yaml", f"a: https://bob:{SECRET}@git.example/{'x' * 25} : c: d\n"),
    ],
)
def test_unreadable_file_reason_hides_the_url(tmp_path, capsys, name, content):
    code, out, err = _scan(tmp_path, capsys, name, content)

    assert code == 2
    assert "line" in err
    # PyYAML quotes the line, and may cut it in the middle of the password.
    assert SECRET[-6:] not in out + err


def test_internal_error_hides_the_url(tmp_path, capsys, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError(f"no luck with https://bob:{SECRET}@git.example/")

    monkeypatch.setattr(cli, "discover", broken)
    code, out, err = _scan(tmp_path, capsys, "SKILL.md", "x")
    assert code == 2
    assert "git.example" in err
    assert SECRET not in out + err


def test_provider_error_hides_the_url():
    with pytest.raises(DataUnavailable) as info:
        ReachabilityProvider(max_attempts=1).probe(f"http://bob:x {SECRET}@public.test/?k={SECRET}")
    assert "public.test" in str(info.value)
    assert SECRET not in str(info.value)
    with pytest.raises(DataUnavailable) as info:
        PyPIProvider(max_attempts=1).latest_version("flask")
    assert "https://pypi.org/pypi/flask/json" in str(info.value)


def test_fingerprint_still_uses_the_declared_line(tmp_path, capsys):
    line = f"tool @ git+https://bob:{SECRET}@git.example/o/r.git"
    _, out, _ = _scan(tmp_path, capsys, "requirements.txt", line + "\n")
    (result,) = json.loads(out)["runs"][0]["results"]
    location = SourceLocation(path="requirements.txt", start_line=1, snippet=line)
    assert result["partialFingerprints"]["primary"] == compute_fingerprint("DEP-unpinned", location)


# --- triage ------------------------------------------------------------------


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_triage_never_shows_the_secret_to_the_model(tmp_path, capsys, monkeypatch, fmt):
    graph = pytest.importorskip("mcpsec.triage.graph")
    monkeypatch.setenv("LANGFUSE_DISABLED", "1")
    seen = []

    def chat(system, user, **kwargs):
        seen.append(user)
        raise ConnectionRefusedError("no model")

    monkeypatch.setattr(graph, "chat", chat)
    (tmp_path / "requirements.txt").write_text(
        f"a @ git+https://bob:{SECRET}@git.example/a.git\nb @ https://git.example/b?k={SECRET}\n"
    )
    (tmp_path / "mcp.json").write_text(
        json.dumps({"mcpServers": {"s": {"url": f"http://bob:x {SECRET}@public.test/mcp"}}})
    )
    cli.main(["triage", str(tmp_path), "--format", fmt])
    captured = capsys.readouterr()

    assert len(seen) >= 3
    assert any("git.example/a.git" in message for message in seen)
    assert SECRET not in "".join(seen) + captured.out + captured.err


def test_tracing_mask_hides_the_url():
    tracing = pytest.importorskip("mcpsec.triage.tracing")
    assert tracing.mask(data={"a": [f"https://b:{SECRET}@h.example/"]}) == {"a": ["https://h.example/"]}
