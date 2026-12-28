"""The reachability probe only ever connects to the address it has verified.

Everything runs on loopback: ``net`` resolves a fake public hostname to a public
IP and routes that IP to a local server. Any other non-loopback connection fails
the test, so nothing here can reach the Internet.
"""

from __future__ import annotations

import http.server
import socket
import ssl
import subprocess
import threading

import pytest

from mcpsec.sources import DataUnavailable, ReachabilityProvider
from mcpsec.sources._http import _HttpClient

HOST = "mcp.example.test"
PUBLIC_IP = "93.184.216.34"
OTHER_PUBLIC_IP = "93.184.216.35"


class _Server:
    """Local HTTP(S) server recording the request targets it receives."""

    def __init__(self, status=200, headers=None, tls=None):
        self.requests: list[str] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append(self.path)
                self.send_response(status)
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_CONNECT(self):
                outer.requests.append(self.path)
                self.send_error(502)

            def log_message(self, *args):
                pass

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls is not None:
            self._httpd.socket = tls.wrap_socket(self._httpd.socket, server_side=True)
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture
def serve():
    servers = []

    def _serve(**kwargs):
        servers.append(_Server(**kwargs))
        return servers[-1]

    yield _serve
    for server in servers:
        server.close()


class _Net:
    """Fake DNS and routing table, patched at the ``socket`` boundary."""

    def __init__(self):
        self.dns: dict[str, list[list[str]]] = {}  # host -> successive answers
        self.routes: dict[str, int] = {}  # public IP -> local port

    def resolve(self, host):
        answers = self.dns.get(host)
        if answers is None:
            return [host]  # an IP literal
        return answers.pop(0) if len(answers) > 1 else answers[0]


@pytest.fixture
def net(monkeypatch):
    for name in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    fake = _Net()
    real_connect = socket.create_connection

    def getaddrinfo(host, port, *args, **kwargs):
        host.encode("idna")  # as the real one does, raising UnicodeError
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))
            for ip in fake.resolve(host)
        ]

    def create_connection(address, *args, **kwargs):
        host, port = address
        ip = fake.resolve(host)[0]
        if ip in fake.routes:
            ip, port = "127.0.0.1", fake.routes[ip]
        elif ip != "127.0.0.1":
            raise ConnectionRefusedError(f"no route to {ip} in this test")
        return real_connect((ip, port), *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", create_connection)
    return fake


def _probe(url):
    return ReachabilityProvider(timeout=5, max_attempts=1).probe(url)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirect_to_a_forbidden_address_is_never_followed(net, serve, status):
    internal = serve()
    front = serve(status=status, headers={"Location": f"{internal.url}/private"})
    net.dns[HOST] = [[PUBLIC_IP]]
    net.routes[PUBLIC_IP] = front.port

    # The endpoint answered, which is all the probe has to establish.
    assert _probe(f"http://{HOST}/mcp") == "reachable"
    assert front.requests == ["/mcp"]
    assert internal.requests == []


def test_probe_connects_to_the_verified_address_when_dns_changes(net, serve):
    front, internal = serve(), serve()
    net.dns[HOST] = [[PUBLIC_IP], ["127.0.0.1"]]
    net.routes[PUBLIC_IP] = front.port

    assert _probe(f"http://{HOST}:{internal.port}/mcp") == "reachable"
    assert front.requests == ["/mcp"]
    assert internal.requests == []


def test_host_with_one_forbidden_address_is_blocked(net, serve):
    front = serve()
    net.dns[HOST] = [[PUBLIC_IP, "127.0.0.1"]]
    net.routes[PUBLIC_IP] = front.port

    with pytest.raises(DataUnavailable) as info:
        _probe(f"http://{HOST}/mcp")
    assert info.value.kind == "blocked"
    assert front.requests == []


def test_probe_falls_back_to_the_next_verified_address(net, serve):
    front = serve()
    net.dns[HOST] = [[OTHER_PUBLIC_IP, PUBLIC_IP]]
    net.routes[PUBLIC_IP] = front.port

    assert _probe(f"http://{HOST}/mcp") == "reachable"
    assert front.requests == ["/mcp"]


def test_refused_connection_is_still_unreachable(net):
    net.dns[HOST] = [[PUBLIC_IP]]

    assert _probe(f"http://{HOST}/mcp") == "unreachable"


@pytest.fixture
def tls_server(serve, tmp_path, monkeypatch):
    """HTTPS server whose certificate is trusted, and valid for ``HOST`` only."""
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    return serve(tls=context)


def test_tls_certificate_is_checked_against_the_hostname(net, tls_server):
    other = "other.example.test"
    net.dns[HOST] = net.dns[other] = [[PUBLIC_IP]]
    net.routes[PUBLIC_IP] = tls_server.port

    assert _probe(f"https://{HOST}/mcp") == "reachable"
    with pytest.raises(DataUnavailable, match="CERTIFICATE_VERIFY_FAILED"):
        _probe(f"https://{other}/mcp")
    assert tls_server.requests == ["/mcp"]


def test_untrusted_tls_certificate_is_rejected(net, tls_server, monkeypatch):
    monkeypatch.delenv("SSL_CERT_FILE")
    net.dns[HOST] = [[PUBLIC_IP]]
    net.routes[PUBLIC_IP] = tls_server.port

    with pytest.raises(DataUnavailable, match="CERTIFICATE_VERIFY_FAILED"):
        _probe(f"https://{HOST}/mcp")
    assert tls_server.requests == []


def test_configured_proxy_is_still_used(net, serve, monkeypatch):
    proxy = serve()
    monkeypatch.setenv("http_proxy", proxy.url)
    net.dns[HOST] = [[PUBLIC_IP]]

    assert _probe(f"http://{HOST}/mcp") == "reachable"
    assert proxy.requests == [f"http://{HOST}/mcp"]


def test_configured_https_proxy_is_still_used(net, serve, monkeypatch):
    proxy = serve()
    monkeypatch.setenv("https_proxy", proxy.url)
    net.dns[HOST] = [[PUBLIC_IP]]

    with pytest.raises(DataUnavailable, match="502"):  # the test proxy opens no tunnel
        _probe(f"https://{HOST}/mcp")
    assert proxy.requests == [f"{HOST}:443"]


def test_cached_response_is_not_reused_for_another_destination(net, serve):
    first, second = serve(), serve()
    net.routes = {PUBLIC_IP: first.port, OTHER_PUBLIC_IP: second.port}
    client = _HttpClient(timeout=5, max_attempts=1)

    client.get(f"http://{HOST}/mcp", addresses=[PUBLIC_IP])
    client.get(f"http://{HOST}/mcp", addresses=[OTHER_PUBLIC_IP])
    assert (first.requests, second.requests) == (["/mcp"], ["/mcp"])
