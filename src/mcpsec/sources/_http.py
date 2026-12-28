"""Private HTTP machinery for data-source providers.

All network I/O in the scanner lives here (and in the providers that use it),
never in a rule (ADR-0007). Uses only the standard-library ``urllib`` so the base
install stays PyYAML-only. A request is bounded in time (``timeout`` per network
operation, ``max_seconds`` overall), bounded in attempts (``max_attempts``), and
memoized per client instance for the duration of a run.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import queue
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import SplitResult, urlsplit

from ..urls import display_url, redact_urls

# Bounded defaults. The exact values are "to verify" against the real rate limits
# and Terms of Service of PyPI, npm, and OSV.dev before shipping (ADR-0007).
DEFAULT_TIMEOUT = 10.0  # seconds — to verify
DEFAULT_ATTEMPTS = 2  # total attempts — to verify
# ``timeout`` restarts at every read, so a peer sending one byte at a time never
# trips it. This is the limit for one URL, retries and all addresses included.
DEFAULT_MAX_SECONDS = 30.0
# What a whole scan may lose on requests that fail. The reserve lets each of the
# three registries fail once more after the shared part is gone.
MAX_LOST_SECONDS = 300.0
_REGISTRY_RESERVE = 3 * DEFAULT_MAX_SECONDS
MAX_FAILURES_IN_A_ROW = 2
# Addresses tried for one host. All of them are checked, whatever their number.
MAX_ADDRESSES = 4
# Upper bound on a response body: a hostile endpoint must not exhaust memory.
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_ALLOWED_SCHEMES = frozenset({"http", "https"})


class DataUnavailable(Exception):
    """A data source could not return usable data.

    Raised on timeout, a non-404 HTTP error, a malformed payload, or a network
    refusal. It never crashes the scan: online rules translate it to a
    note-level diagnostic and it never becomes an error verdict (ADR-0007).

    ``kind`` discriminates the cause for callers that treat some failures as a
    definite outcome (e.g. the reachability probe treats "refused" as
    "unreachable" but re-raises a timeout). ``host`` is set when the failure comes
    from a host, not from the name or the address that was asked for.
    """

    def __init__(
        self, message: str, *, kind: str = "network", host: str | None = None
    ) -> None:
        super().__init__(redact_urls(message))
        self.kind = kind
        self.host = host


def run_bounded[T](seconds: float, what: str, func: Callable[..., T], *args: Any) -> T:
    """Return ``func(*args)``, or raise ``DataUnavailable`` after ``seconds``.

    A name lookup cannot be interrupted, so the call runs in a daemon thread that
    is abandoned when time is up. It does not keep the process alive.
    """
    outcome: queue.SimpleQueue = queue.SimpleQueue()

    def run() -> None:
        try:
            outcome.put((func(*args), None))
        except BaseException as exc:  # noqa: BLE001 - raised again by the caller
            outcome.put((None, exc))

    threading.Thread(target=run, daemon=True).start()
    try:
        result, error = outcome.get(timeout=seconds)
    except queue.Empty:
        raise DataUnavailable(
            f"no complete answer within {seconds:g} s: {what}", kind="timeout"
        ) from None
    if error is not None:
        raise error
    return result


class NetworkBudget:
    """Keeps a scan from waiting for hosts that do not answer. One per scan.

    A host that fails twice in a row is not contacted again. When the shared time
    is used up, MCP servers are not contacted any more, and a registry is given up
    at its first failure: one that answers is read to the end, however long.
    """

    # The host did its part, whatever we think of the answer.
    _ANSWERED = frozenset({"http", "redirect", "too-large"})
    # Nothing was asked: the URL is broken or its address is forbidden.
    _NOT_ASKED = frozenset({"invalid", "blocked"})

    def __init__(self) -> None:
        self._left = MAX_LOST_SECONDS - _REGISTRY_RESERVE
        self._failures: dict[str, int] = {}
        self._given_up: dict[str, str] = {}

    @contextlib.contextmanager
    def request(self, host: str, max_seconds: float, *, registry: bool) -> Iterator[float]:
        """Wrap one request; yields the seconds it may take."""
        reason = self._given_up.get(host)
        if reason is None and self._left <= 0 and not registry:
            reason = "too much time already lost on hosts that do not answer"
        if reason is not None:
            raise DataUnavailable(f"not contacted: {reason}", kind="skipped", host=host)
        started = time.monotonic()
        try:
            yield max_seconds if registry else min(max_seconds, self._left)
        except DataUnavailable as exc:
            exc.host = host
            if exc.kind in self._ANSWERED:
                self._failures.pop(host, None)
                raise
            self._left -= time.monotonic() - started
            if exc.kind not in self._NOT_ASKED:
                self._failures[host] = self._failures.get(host, 0) + 1
                if self._failures[host] >= MAX_FAILURES_IN_A_ROW:
                    self._given_up[host] = f"{host} failed twice in a row"
                elif self._left <= 0:
                    self._given_up[host] = f"{host} failed and too much time is already lost"
            raise
        self._failures.pop(host, None)


class _HttpClient:
    """Bounded-timeout, bounded-retry, per-run memoized fetcher over ``urllib``."""

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_attempts: int = DEFAULT_ATTEMPTS,
        max_seconds: float = DEFAULT_MAX_SECONDS,
        budget: NetworkBudget | None = None,
    ) -> None:
        self._timeout = timeout
        self._max_attempts = max_attempts
        self._max_seconds = max_seconds
        self._budget = budget or NetworkBudget()
        self._cache: dict[tuple[Any, ...], Any] = {}

    def get_json(self, url: str) -> Any:
        """GET a JSON resource; ``None`` on 404. Raises ``DataUnavailable``."""
        raw = self._fetch("GET", url)
        if raw is None:
            return None
        return self._parse(url, raw)

    def post_json(self, url: str, payload: dict) -> Any:
        """POST a JSON body; ``None`` on 404. Raises ``DataUnavailable``."""
        raw = self._fetch("POST", url, payload)
        if raw is None:
            return None
        return self._parse(url, raw)

    def get(
        self,
        url: str,
        *,
        addresses: list[str] | None = None,
        max_seconds: float | None = None,
    ) -> bytes | None:
        """GET raw bytes; ``None`` on 404. Raises ``DataUnavailable``.

        With ``addresses`` (verified by :func:`public_addresses`), connect to one
        of them without resolving the host again, and do not follow redirects: a
        3xx raises ``DataUnavailable`` with ``kind="redirect"``. Only the status
        matters to that caller, so the body is not read and ``b""`` is returned:
        an SSE endpoint keeps its body open forever. That caller also holds the
        network budget, which covers the name lookup, and gives ``max_seconds``.
        """
        return self._fetch("GET", url, addresses=addresses, max_seconds=max_seconds)

    def _fetch(
        self,
        method: str,
        url: str,
        payload: dict | None = None,
        addresses: list[str] | None = None,
        max_seconds: float | None = None,
    ) -> bytes | None:
        key = (
            method,
            url,
            json.dumps(payload, sort_keys=True) if payload is not None else None,
            tuple(addresses) if addresses is not None else None,
        )
        if key in self._cache:
            return self._cache[key]
        with (
            self._budget.request(host_of(url), self._max_seconds, registry=True)
            if addresses is None
            else contextlib.nullcontext(max_seconds or self._max_seconds)
        ) as seconds:
            result = run_bounded(
                seconds, display_url(url), self._attempt, method, url, payload, addresses, seconds
            )
        self._cache[key] = result
        return result

    def _attempt(
        self,
        method: str,
        url: str,
        payload: dict | None,
        addresses: list[str] | None,
        max_seconds: float,
    ) -> bytes | None:
        deadline = time.monotonic() + max_seconds
        shown = display_url(url)
        scheme = _split(url).scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            # urlopen also serves file:// and ftp:// -- a scanned config must never
            # make the scanner read local files or speak other protocols.
            raise DataUnavailable(f"unsupported URL scheme {scheme!r}", kind="invalid")
        body: bytes | None = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            request = urllib.request.Request(
                url, data=body, headers=headers, method=method
            )
        except ValueError as exc:
            raise DataUnavailable(f"invalid URL {shown!r}", kind="invalid") from exc

        last: DataUnavailable | None = None
        for _ in range(self._max_attempts):
            if last is not None and time.monotonic() >= deadline:
                break
            try:
                open_url = (
                    urllib.request.urlopen
                    if addresses is None
                    else _pinned_opener(request.host, addresses, deadline).open
                )
                with open_url(request, timeout=self._timeout) as response:  # nosec B310 - scheme checked above
                    data = b"" if addresses is not None else response.read(MAX_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                exc.close()
                # 404 is a normal "no data" result; every other status means the
                # source could not serve usable data (no retry — the server
                # answered).
                if exc.code == 404:
                    return None
                raise DataUnavailable(
                    f"HTTP {exc.code} from {shown}",
                    kind="redirect" if 300 <= exc.code < 400 else "http",
                ) from exc
            except urllib.error.URLError as exc:
                last = _classify_urlerror(exc, shown)
            except TimeoutError:
                last = DataUnavailable(f"timeout from {shown}", kind="timeout")
            except ConnectionRefusedError:
                last = DataUnavailable(f"connection refused by {shown}", kind="refused")
            except OSError as exc:
                last = DataUnavailable(f"network error from {shown}: {exc}", kind="network")
            except (http.client.InvalidURL, ValueError) as exc:
                # The URL, or the target of a redirect: trying again changes nothing.
                raise DataUnavailable(f"invalid URL or redirect: {shown!r}", kind="invalid") from exc
            except http.client.HTTPException as exc:
                # The type only: the message quotes bytes chosen by the server.
                last = DataUnavailable(
                    f"invalid HTTP response from {shown} ({type(exc).__name__})",
                    kind="malformed",
                )
            else:
                if len(data) > MAX_RESPONSE_BYTES:
                    raise DataUnavailable(
                        f"response from {shown} exceeds {MAX_RESPONSE_BYTES} bytes",
                        kind="too-large",
                    )
                return data

        if last is None:  # pragma: no cover - max_attempts >= 1 always sets it
            raise DataUnavailable(f"no attempt made for {shown}", kind="network")
        raise DataUnavailable(
            f"request failed after {self._max_attempts} attempts: {shown} ({last})",
            kind=last.kind,
        ) from last

    @staticmethod
    def _parse(url: str, raw: bytes) -> Any:
        try:
            return json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise DataUnavailable(
                f"malformed JSON from {display_url(url)}", kind="malformed", host=host_of(url)
            ) from exc


def _classify_urlerror(exc: urllib.error.URLError, shown: str) -> DataUnavailable:
    reason = exc.reason
    if isinstance(reason, ConnectionRefusedError):
        return DataUnavailable(f"connection refused by {shown}", kind="refused")
    if isinstance(reason, (socket.timeout, TimeoutError)):
        return DataUnavailable(f"timeout from {shown}", kind="timeout")
    return DataUnavailable(f"network error from {shown}: {reason}", kind="network")


def _split(url: str) -> SplitResult:
    try:
        return urlsplit(url)
    except ValueError as exc:
        raise DataUnavailable(f"invalid URL {display_url(url)!r}", kind="invalid") from exc


def host_of(url: str) -> str:
    """Host name of ``url``, ``""`` without one. Raises ``DataUnavailable``."""
    return (_split(url).hostname or "").rstrip(".")


# The only IPv6 block allocated for global unicast (RFC 4291, IANA registry).
_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")  # RFC 6052
_ISATAP = frozenset({0x00005EFE, 0x02005EFE})  # RFC 5214, bits 64 to 95


def _is_public(address: str) -> bool:
    """True for a global unicast address, IPv4 embedded in IPv6 included.

    ``is_global`` alone is not enough: it is true for site-local, multicast and
    several IPv6 forms that carry a private IPv4. An operator's own NAT64 prefix
    looks like any other global address and cannot be recognized here.
    """
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if ip.version == 6:
        embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if ip.ipv4_mapped or ip in _NAT64:
            return _is_public(str(embedded))
        if ip not in _GLOBAL_UNICAST:
            return False
        if (int(ip) >> 32) & 0xFFFFFFFF in _ISATAP and not _is_public(str(embedded)):
            return False
    return ip.is_global and not ip.is_multicast


def public_addresses(url: str) -> list[str]:
    """Addresses of ``url``'s host if all of them are public (global), else ``[]``.

    Used before probing a URL taken from a scanned (untrusted) file, so an
    ``--online`` scan in CI cannot be turned into an SSRF against loopback,
    private networks or cloud metadata endpoints (169.254.169.254). Pass the
    result to ``_HttpClient.get`` so the request goes to an address checked here.
    Raises ``DataUnavailable`` when ``url`` cannot be parsed.
    """
    host = _split(url).hostname
    if not host:
        return []
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, ValueError):  # ValueError: not encodable as a host name
        return []
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    if all(_is_public(address) for address in addresses):
        return addresses
    return []


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Surface a 3xx as an ``HTTPError``, without even parsing its target."""

    def http_error_302(self, *args: Any, **kwargs: Any) -> None:
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _connect(
    addresses: list[str], port: int, timeout: float, deadline: float
) -> socket.socket:
    """Connect to the first address that answers; raise the last error.

    A refusal is only conclusive when every address was tried.
    """
    last: OSError | None = None
    for tried, address in enumerate(addresses):
        remaining = deadline - time.monotonic()
        if tried == MAX_ADDRESSES or remaining <= 0:
            raise OSError(f"no answer from {tried} of {len(addresses)} addresses")
        try:
            return socket.create_connection((address, port), min(timeout, remaining))
        except OSError as exc:
            last = exc
    raise last or OSError("no address to connect to")


def _pinned_opener(
    host: str, addresses: list[str], deadline: float
) -> urllib.request.OpenerDirector:
    """Opener for one ``host``: verified addresses only, no redirects.

    TLS still verifies the certificate against the hostname, not the address.
    When a proxy is configured, ``urllib`` rewrites ``request.host`` to the proxy:
    that connection is left alone, and the proxy resolves the target itself.
    """
    context = ssl.create_default_context()

    class PinnedHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = _connect(addresses, self.port, self.timeout, deadline)

    class PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            sock = _connect(addresses, self.port, self.timeout, deadline)
            self.sock = context.wrap_socket(sock, server_hostname=self.host)

    class PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            if req.host != host:
                return super().http_open(req)
            return self.do_open(PinnedHTTPConnection, req)

    class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            if req.host != host:
                return super().https_open(req)
            return self.do_open(PinnedHTTPSConnection, req)

    return urllib.request.build_opener(
        _NoRedirect, PinnedHTTPHandler, PinnedHTTPSHandler
    )
