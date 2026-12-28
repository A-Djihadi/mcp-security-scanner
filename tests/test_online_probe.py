"""An online scan always produces its report, whatever the network answers.

Loopback only: DNS and routing are faked by the ``net`` fixture.
"""

from __future__ import annotations

import http.client
import io
import json
import socket
import threading
import time
import urllib.request

import pytest
from test_reachability_destination import HOST, PUBLIC_IP, net, serve  # noqa: F401

from mcpsec import cli
from mcpsec.sources import (
    DataUnavailable,
    NpmProvider,
    PyPIProvider,
    ReachabilityProvider,
)

SSE_HEADERS = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
NOT_HTTP = b"SSH-2.0-OpenSSH_9.6\r\n"
BROKEN_REDIRECT = b"HTTP/1.1 302 Found\r\nLocation: http://[\r\nContent-Length: 0\r\n\r\n"
TRUNCATED_BODY = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nabc"


@pytest.fixture
def raw_server():
    """Start TCP servers that send fixed bytes, then optionally stay open or drip."""
    stop = threading.Event()
    listeners = []

    def answer(conn, payload, hold, drip):
        with conn:
            try:
                conn.recv(4096)
                conn.sendall(payload)
                while drip and not stop.wait(0.05):
                    conn.sendall(drip)
                if hold:
                    stop.wait(30)
            except OSError:
                pass  # the client gave up, which is what some tests expect

    def start(payload=b"", *, hold=False, drip=b""):
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def loop():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                threading.Thread(
                    target=answer, args=(conn, payload, hold, drip), daemon=True
                ).start()

        threading.Thread(target=loop, daemon=True).start()
        return listener.getsockname()[1]

    yield start
    stop.set()
    for listener in listeners:
        listener.close()


def _probe(url, **kwargs):
    return ReachabilityProvider(**{"timeout": 1, "max_attempts": 1, **kwargs}).probe(url)


def _kind(url, **kwargs):
    with pytest.raises(DataUnavailable) as info:
        _probe(url, **kwargs)
    return info.value.kind


def _scan(tmp_path, files):
    """Scan a repo holding ``files`` plus one error-level finding, online."""
    repo = tmp_path / "repo"
    repo.mkdir()
    for name, content in files.items():
        (repo / name).write_text(content, encoding="utf-8")
    out = tmp_path / "report.sarif"
    code = cli.main(["scan", str(repo), "--online", "--output", str(out)])
    results = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]
    return code, results


def _config(url=None):
    servers = {"shell": {"command": "bash", "args": ["-c", "echo"]}}
    if url is not None:
        servers["remote"] = {"type": "http", "url": url}
    return json.dumps({"mcpServers": servers})


# --- the full command --------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "payload", "hold", "diagnostic"),
    [
        pytest.param(f"http://{HOST}/sse", SSE_HEADERS, True, False, id="silent-sse"),
        pytest.param(f"http://{HOST}/mcp", NOT_HTTP, False, True, id="not-http"),
        pytest.param(f"http://{HOST}/mcp", BROKEN_REDIRECT, False, False, id="broken-redirect"),
        pytest.param(f"http://{PUBLIC_IP}:abc/mcp", b"", False, True, id="port"),
        pytest.param(f"http://name:word@{PUBLIC_IP}/mcp", b"", False, True, id="userinfo"),
        pytest.param(f"http://{PUBLIC_IP}/a b", b"", False, True, id="space"),
        pytest.param("http://[::1/mcp", b"", False, True, id="bracket"),
        pytest.param("http://\ud800.test/mcp", b"", False, True, id="surrogate"),
    ],
)
def test_scan_reports_everything_despite_a_bad_endpoint(
    net, raw_server, tmp_path, url, payload, hold, diagnostic  # noqa: F811
):
    net.dns[HOST] = [[PUBLIC_IP]]
    net.routes[PUBLIC_IP] = raw_server(payload, hold=hold)

    code, results = _scan(tmp_path, {".mcp.json": _config(url)})

    levels = {r["ruleId"]: r["level"] for r in results}
    assert code == 1
    assert levels["MCP-shell-unrestricted"] == "error"
    assert levels["MCP-insecure-transport"] == "error"
    assert levels.get("MCP-unreachable-diagnostic") == ("note" if diagnostic else None)


class _FailingBody(io.BytesIO):
    def __init__(self, error):
        super().__init__()
        self._error = error

    def read(self, *args):
        raise self._error


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(http.client.BadStatusLine("x"), id="not-http"),
        pytest.param(ValueError("Invalid IPv6 URL"), id="broken-redirect"),
        pytest.param(_FailingBody(TimeoutError("timed out")), id="body-timeout"),
        pytest.param(_FailingBody(http.client.IncompleteRead(b"")), id="body-truncated"),
        pytest.param(b"[]", id="json-list"),
        pytest.param(b'{"info": null}', id="json-null"),
        pytest.param(b"[" * 200_000, id="json-too-deep"),
    ],
)
def test_scan_reports_everything_despite_a_bad_registry(monkeypatch, tmp_path, answer):
    def urlopen(request, **kwargs):
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(answer) if isinstance(answer, bytes) else answer

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    code, results = _scan(
        tmp_path, {".mcp.json": _config(), "requirements.txt": "flask==2.0.0\n"}
    )

    notes = {
        r["ruleId"] for r in results if r["level"] == "note" and "data unavailable" in r["message"]["text"]
    }
    assert code == 1
    assert "MCP-shell-unrestricted" in {r["ruleId"] for r in results}
    assert notes == {"DEP-outdated", "DEP-known-vulnerability"}


def test_scan_survives_a_dependency_name_that_cannot_be_encoded(monkeypatch, tmp_path):
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: io.BytesIO(b"{}"))
    manifest = json.dumps({"dependencies": {"\ud800": "1.0.0"}})
    code, results = _scan(tmp_path, {".mcp.json": _config(), "package.json": manifest})

    assert code == 1
    assert "DEP-outdated" in {r["ruleId"] for r in results}


# --- registries --------------------------------------------------------------


@pytest.mark.parametrize("provider", [PyPIProvider, NpmProvider])
def test_registry_record_without_a_version_is_unavailable(monkeypatch, provider):
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: io.BytesIO(b"{}"))
    with pytest.raises(DataUnavailable) as info:
        provider().latest_version("flask")
    assert info.value.kind == "malformed"


# --- the probe: the status is enough -----------------------------------------


@pytest.mark.parametrize("payload", [SSE_HEADERS, TRUNCATED_BODY], ids=["sse", "truncated"])
def test_probe_does_not_read_the_body(net, raw_server, payload):  # noqa: F811
    net.dns[HOST] = [[PUBLIC_IP]]
    net.routes[PUBLIC_IP] = raw_server(payload, hold=True)

    started = time.monotonic()
    assert _probe(f"http://{HOST}/mcp", timeout=10) == "reachable"
    assert time.monotonic() - started < 5


@pytest.mark.parametrize("status", [401, 404, 405, 500])
def test_any_http_status_means_reachable(net, serve, status):  # noqa: F811
    net.dns[HOST] = [[PUBLIC_IP]]
    net.routes[PUBLIC_IP] = serve(status=status).port

    assert _probe(f"http://{HOST}/mcp") == "reachable"


@pytest.mark.parametrize("location", ["http://[", "file:///etc/hostname"])
def test_redirect_target_is_not_interpreted(net, serve, location):  # noqa: F811
    net.dns[HOST] = [[PUBLIC_IP]]
    net.routes[PUBLIC_IP] = serve(status=302, headers={"Location": location}).port

    assert _probe(f"http://{HOST}/mcp") == "reachable"


def test_answer_that_is_not_http_is_malformed(net, raw_server):  # noqa: F811
    net.dns[HOST] = [[PUBLIC_IP]]
    net.routes[PUBLIC_IP] = raw_server(NOT_HTTP)

    assert _kind(f"http://{HOST}/mcp") == "malformed"


@pytest.mark.parametrize(
    "url", [f"http://{PUBLIC_IP}:abc/mcp", f"http://{PUBLIC_IP}/a b", "http://[::1/mcp"]
)
def test_broken_url_is_invalid(net, url):  # noqa: F811
    assert _kind(url) == "invalid"


def test_host_name_that_cannot_be_encoded_is_blocked():
    # The real getaddrinfo rejects this label before any lookup.
    assert _kind(f"http://{'a' * 70}.test/mcp") == "blocked"


# --- the probe: bounded ------------------------------------------------------


def test_slow_headers_cannot_outlast_the_total_time(net, raw_server):  # noqa: F811
    net.dns[HOST] = [[PUBLIC_IP]]
    net.routes[PUBLIC_IP] = raw_server(b"HTTP/1.1 200 OK\r\nX-Slow: ", drip=b"a")

    started = time.monotonic()
    assert _kind(f"http://{HOST}/mcp", timeout=5, max_seconds=0.5) == "timeout"
    assert time.monotonic() - started < 4


def test_slow_name_resolution_is_bounded(net, monkeypatch):  # noqa: F811
    release = threading.Event()

    def getaddrinfo(*args, **kwargs):
        release.wait(20)
        raise socket.gaierror("no answer")

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    started = time.monotonic()
    try:
        assert _kind(f"http://{HOST}/mcp", timeout=0.5) == "timeout"
        assert time.monotonic() - started < 10
    finally:
        release.set()


def test_number_of_addresses_tried_is_capped(net, monkeypatch):  # noqa: F811
    net.dns[HOST] = [[f"93.184.216.{n}" for n in range(1, 201)]]
    tried = []

    def create_connection(address, *args, **kwargs):
        tried.append(address[0])
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(socket, "create_connection", create_connection)
    # Not "unreachable": 196 addresses were left untried.
    assert _kind(f"http://{HOST}/mcp") == "network"
    assert tried == ["93.184.216.1", "93.184.216.2", "93.184.216.3", "93.184.216.4"]


def test_forbidden_address_after_the_cap_still_blocks(net):  # noqa: F811
    net.dns[HOST] = [[f"93.184.216.{n}" for n in range(1, 21)] + ["10.0.0.5"]]

    assert _kind(f"http://{HOST}/mcp") == "blocked"


# --- addresses ---------------------------------------------------------------


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1", "0.0.0.0", "10.0.0.5", "100.64.0.1", "169.254.169.254", "224.0.0.1",
        "::1", "fd00::1", "fe80::1", "fe80::1%eth0", "fec0::1", "ff02::1",
        # IPv4 written as IPv6: mapped, compatible, translated, 6to4, Teredo
        "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::7f00:1", "::ffff:0:7f00:1",
        "2002:7f00:1::", "2001:0:7f00:1::1",
        # NAT64 (well-known and local-use prefixes), ISATAP
        "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::a00:5", "64:ff9b:1::7f00:1",
        "2606:4700::5efe:a00:5", "2606:4700::200:5efe:a00:5",
    ],
)
def test_forbidden_address_is_refused(net, ip):  # noqa: F811
    net.dns[HOST] = [[ip]]
    net.routes[ip] = 1  # would be "unreachable" if it were tried

    assert _kind(f"http://{HOST}/mcp") == "blocked"


@pytest.mark.parametrize(
    "ip", [PUBLIC_IP, "2606:4700::1111", "::ffff:93.184.216.34", "64:ff9b::5db8:d822"]
)
def test_public_address_is_still_probed(net, serve, ip):  # noqa: F811
    net.dns[HOST] = [[ip]]
    net.routes[ip] = serve().port

    assert _probe(f"http://{HOST}/mcp") == "reachable"
