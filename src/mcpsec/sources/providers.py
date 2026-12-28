"""Data-source providers: OSV.dev, PyPI, npm, and a reachability probe.

Each provider wraps a shared, memoized, bounded HTTP client and exposes a small,
domain-specific method. Providers are injected into online rules at construction,
so a rule's ``check()`` stays I/O-free and deterministic over
``(target, provider-output)`` (ADR-0007). All endpoint shapes and rate limits are
marked "to verify" and pinned by the test fixtures in ``tests/``.
"""

from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import quote

from ..urls import display_url
from ._http import (
    DEFAULT_ATTEMPTS,
    DEFAULT_MAX_SECONDS,
    DEFAULT_TIMEOUT,
    DataUnavailable,
    NetworkBudget,
    _HttpClient,
    host_of,
    public_addresses,
    run_bounded,
)

# Endpoints — exact host/paths are "to verify" against the live services.
OSV_HOST = "api.osv.dev"
OSV_MAX_PAGES = 20  # for one query
OSV_BASE = f"https://{OSV_HOST}"  # to verify
PYPI_JSON_BASE = "https://pypi.org/pypi"  # PyPI JSON API — to verify
NPM_REGISTRY = "https://registry.npmjs.org"  # npm registry — to verify


def _path_segment(value: Any, safe: str = "/") -> str:
    """Percent-encode a name from a scanned file or a registry answer."""
    try:
        return quote(value, safe=safe)
    except (TypeError, ValueError) as exc:  # not a string, or a lone surrogate
        raise DataUnavailable(f"unusable name {value!r}", kind="invalid") from exc


def _version(data: Any, section: str, key: str) -> str:
    """``data[section][key]``; a record without it says nothing about the version."""
    record = data.get(section) if isinstance(data, dict) else None
    version = record.get(key) if isinstance(record, dict) else None
    if not isinstance(version, str):
        raise DataUnavailable(f"registry record has no {section}.{key}", kind="malformed")
    return version


class PyPIProvider:
    """Latest version from the PyPI JSON API (``/pypi/<name>/json``)."""

    def __init__(
        self,
        *,
        client: _HttpClient | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_attempts: int = DEFAULT_ATTEMPTS,
        budget: NetworkBudget | None = None,
    ) -> None:
        self._client = client or _HttpClient(
            timeout=timeout, max_attempts=max_attempts, budget=budget
        )

    def latest_version(self, name: str) -> str | None:
        """Return the latest version, or ``None`` when the package is unknown (404)."""
        data = self._client.get_json(f"{PYPI_JSON_BASE}/{_path_segment(name)}/json")
        if data is None:
            return None
        return _version(data, "info", "version")  # to verify: latest-version field


class NpmProvider:
    """Latest version from the npm registry (``/<name>``, ``dist-tags.latest``)."""

    def __init__(
        self,
        *,
        client: _HttpClient | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_attempts: int = DEFAULT_ATTEMPTS,
        budget: NetworkBudget | None = None,
    ) -> None:
        self._client = client or _HttpClient(
            timeout=timeout, max_attempts=max_attempts, budget=budget
        )

    def latest_version(self, name: str) -> str | None:
        """Return the latest version, or ``None`` when the package is unknown (404)."""
        # Scoped names (``@scope/pkg``) encode their ``/`` as ``%2F`` — to verify.
        data = self._client.get_json(f"{NPM_REGISTRY}/{_path_segment(name, safe='@')}")
        if data is None:
            return None
        return _version(data, "dist-tags", "latest")  # to verify: latest-version field


class OSVProvider:
    """OSV.dev vulnerability queries (batch + full record)."""

    def __init__(
        self,
        *,
        client: _HttpClient | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_attempts: int = DEFAULT_ATTEMPTS,
        budget: NetworkBudget | None = None,
    ) -> None:
        self._client = client or _HttpClient(
            timeout=timeout, max_attempts=max_attempts, budget=budget
        )

    def query_batch(self, queries: list[dict]) -> dict:
        """``POST /v1/querybatch`` with ``{"queries": [...]}``.

        The exact request/response shape (input order, ``next_page_token``
        pagination) is "to verify"; the provider returns the parsed JSON for the
        rule to interpret.
        """
        data = self._client.post_json(
            f"{OSV_BASE}/v1/querybatch", {"queries": queries}
        )
        if data is None:
            raise DataUnavailable("OSV.dev querybatch returned no data", kind="http", host=OSV_HOST)
        if not isinstance(data, dict):
            raise DataUnavailable(
                "OSV.dev querybatch returned malformed data", kind="malformed", host=OSV_HOST
            )
        return data

    def query_vulns(self, queries: list[dict]) -> list[dict]:
        """Return every vuln summary for ``queries``, following pagination.

        Query/response shape pinned from the OSV.dev docs (to verify): each query
        is ``{"package": {"name", "ecosystem"}, "version"}`` and a response is
        ``{"results": [{"vulns": [{"id", "modified"}], "next_page_token"}]}`` in
        input order. When a result carries ``next_page_token``, the same query is
        re-sent with ``page_token`` set; queries without a token are dropped from
        the follow-up request. See the fixtures in ``tests/``.

        A page seen before, more than ``OSV_MAX_PAGES``, or an answer that does not
        match the request raises ``DataUnavailable``: a partial list would look like a
        complete one.
        """
        summaries: list[dict] = []
        active = list(queries)
        seen: set[str] = set()
        while active:
            page = json.dumps(active, sort_keys=True)
            if page in seen or len(seen) == OSV_MAX_PAGES:
                raise DataUnavailable(
                    "OSV.dev querybatch pagination does not end", kind="malformed", host=OSV_HOST
                )
            seen.add(page)
            data = self.query_batch(active)
            results = data.get("results") if isinstance(data, dict) else None
            if not isinstance(results, list) or len(results) != len(active):
                raise DataUnavailable(
                    "OSV.dev querybatch does not answer every query",
                    kind="malformed",
                    host=OSV_HOST,
                )
            next_queries: list[dict] = []
            for query, result in zip(active, results):
                vulns = (result.get("vulns") or []) if isinstance(result, dict) else None
                if not isinstance(vulns, list) or not all(
                    isinstance(vuln, dict) and vuln.get("id") for vuln in vulns
                ):
                    raise DataUnavailable(
                        "OSV.dev querybatch returned a malformed result",
                        kind="malformed",
                        host=OSV_HOST,
                    )
                summaries.extend(vulns)
                token = result.get("next_page_token")
                if token:
                    next_queries.append({**query, "page_token": token})
            active = next_queries
        return summaries

    def get_vuln(self, vuln_id: str) -> dict | None:
        """``GET /v1/vulns/{id}``; ``None`` on 404, ``DataUnavailable`` otherwise."""
        data = self._client.get_json(f"{OSV_BASE}/v1/vulns/{_path_segment(vuln_id)}")
        if data is None:
            return None
        if not isinstance(data, dict):
            raise DataUnavailable(
                f"OSV.dev vuln record for {vuln_id} is malformed", kind="malformed"
            )
        return data


class ReachabilityProvider:
    """HTTP/SSE reachability probe for remote MCP server URLs.

    The exact SSE handshake for streamable endpoints is "to verify"; this
    implementation performs a bounded HTTP GET and treats any HTTP status
    (including 401 and 404) as the endpoint being reachable. It never reads the
    body.
    """

    def __init__(
        self,
        *,
        client: _HttpClient | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_attempts: int = DEFAULT_ATTEMPTS,
        max_seconds: float = DEFAULT_MAX_SECONDS,
        budget: NetworkBudget | None = None,
    ) -> None:
        self._timeout = timeout
        self._max_seconds = max_seconds
        self._budget = budget or NetworkBudget()
        self._client = client or _HttpClient(
            timeout=timeout, max_attempts=max_attempts, max_seconds=max_seconds
        )

    def probe(self, url: str) -> str:
        """Return ``"reachable"`` or ``"unreachable"``.

        A connection refusal is a definite ``"unreachable"``; any other failure
        (timeout, DNS, malformed URL, not HTTP) raises ``DataUnavailable`` because the
        outcome cannot be determined. A redirect is an answer, so the endpoint is
        ``"reachable"``; it is not followed, because its target is chosen by the
        remote server.
        """
        try:
            self._request(url)
            return "reachable"
        except DataUnavailable as exc:
            if exc.kind == "refused":
                return "unreachable"
            if exc.kind in ("redirect", "http"):
                return "reachable"
            raise

    def _request(self, url: str) -> None:
        total = self._timeout + self._max_seconds  # name lookup, then the request
        with self._budget.request(host_of(url), total, registry=False) as seconds:
            deadline = time.monotonic() + seconds
            addresses = run_bounded(
                min(self._timeout, seconds), display_url(url), public_addresses, url
            )
            if not addresses:
                raise DataUnavailable(
                    f"not probed: {display_url(url)} is not a public address (loopback, "
                    "private, link-local or unresolvable)",
                    kind="blocked",
                )
            left = max(0.001, deadline - time.monotonic())
            self._client.get(url, addresses=addresses, max_seconds=min(self._max_seconds, left))


class PopularPackagesProvider:
    """Popularity-ranked package-name seed list for typosquat detection.

    The seed-list source (PyPI "top N" download ranking, npm "top N", or a
    curated allowlist) is an owner decision and is "to verify" for a licenseable,
    offline-cacheable source (ADR-0007). This placeholder returns a small bundled
    list so the rule is runnable; a real source must replace ``_DEFAULT_SEED``.
    """

    def __init__(
        self,
        *,
        client: _HttpClient | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_attempts: int = DEFAULT_ATTEMPTS,
    ) -> None:
        self._client = client or _HttpClient(
            timeout=timeout, max_attempts=max_attempts
        )

    def popular_packages(self) -> list[str]:
        """Return the popularity-ranked seed list.

        The default source is a bundled placeholder ("to verify"); the contract
        is a ``list[str]`` in descending popularity order, injected into the
        ``DEP-unknown`` rule so the rule stays pure.
        """
        return list(_DEFAULT_SEED)


# Placeholder seed list — to verify against a licenseable source (ADR-0007).
_DEFAULT_SEED: list[str] = [
    "requests",
    "flask",
    "numpy",
    "django",
    "pandas",
    "express",
    "react",
    "lodash",
    "axios",
]
