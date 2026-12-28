"""A silent network costs a scan minutes, not hours, and a few lines, not hundreds.

Waiting is added up on a fake clock, never slept.
"""

from __future__ import annotations

import io
import json
import socket
import time
import urllib.error
import urllib.request
from collections import Counter
from urllib.parse import urlsplit

import pytest

from mcpsec import cli
from mcpsec.sources import (
    DataUnavailable,
    NetworkBudget,
    NpmProvider,
    OSVProvider,
    PyPIProvider,
    ReachabilityProvider,
    _http,
)

LIMIT = 300
PUBLIC_IP = "93.184.216.34"


@pytest.fixture
def clock(monkeypatch):
    """``clock.wait(s)`` moves the time forward."""

    class Clock:
        now = 1000.0

        def wait(self, seconds):
            self.now += seconds

        @property
        def waited(self):
            return self.now - 1000.0

    fake = Clock()
    monkeypatch.setattr(time, "monotonic", lambda: fake.now)
    return fake


@pytest.fixture
def silent(clock, monkeypatch):
    """Every name resolves, every packet is dropped. Counts the addresses tried."""
    tried = Counter()

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, port or 0))]

    def drop(address, timeout=None, *args, **kwargs):
        tried[address[0]] += 1
        clock.wait(timeout)
        raise TimeoutError("timed out")

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "create_connection", drop)
    return tried


def _scan(tmp_path, files):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name, content in files.items():
        (repo / name).write_text(content, encoding="utf-8")
    out = tmp_path / "report.sarif"
    code = cli.main(["scan", str(repo), "--online", "--output", str(out)])
    return code, json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]


def _npm(count):
    return json.dumps({"dependencies": {f"package-{i}": "1.0.0" for i in range(count)}}, indent=1)


def _registry(monkeypatch, answer):
    """Replace the registries by ``answer(host, number of the request to this host)``."""
    asked = Counter()

    def urlopen(request, **kwargs):
        host = urlsplit(request.full_url).hostname
        asked[host] += 1
        result = answer(host, asked[host])
        if isinstance(result, Exception):
            raise result
        return io.BytesIO(result)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return asked


ANSWER = b'{"info": {"version": "1"}, "dist-tags": {"latest": "1.0.0"}, "results": [{}]}'


# --- the whole command -------------------------------------------------------


def test_silent_registries_give_one_line_each(silent, clock, tmp_path):
    code, results = _scan(tmp_path, {"package.json": _npm(200)})

    assert code == 0
    assert clock.waited <= LIMIT
    messages = {r["ruleId"]: r["message"]["text"] for r in results}
    assert len(results) == len(messages) == 2
    text = "{} gave no usable answer for 200 dependencies, not fully checked for {} (data unavailable)"
    assert messages == {
        "DEP-outdated": text.format("registry.npmjs.org", "newer versions"),
        "DEP-known-vulnerability": text.format("api.osv.dev", "known vulnerabilities"),
    }
    names = results[0]["properties"]["dependencies"]
    assert len(names) == 200 and "package-7" in names


def test_silent_servers_do_not_hold_the_scan(silent, clock, tmp_path):
    servers = {f"s{i}": {"type": "http", "url": f"https://h{i}.test/mcp"} for i in range(300)}
    _, results = _scan(tmp_path, {".mcp.json": json.dumps({"mcpServers": servers})})

    assert clock.waited <= LIMIT
    notes = [r for r in results if r["ruleId"] == "MCP-unreachable-diagnostic"]
    assert len(notes) == 300
    assert "not contacted" in notes[-1]["message"]["text"]


def test_a_failure_for_some_dependencies_counts_only_them(monkeypatch, tmp_path):
    def answer(host, number):
        broken = host == "registry.npmjs.org" and number in (2, 5)
        return urllib.error.HTTPError("u", 503, "busy", {}, None) if broken else ANSWER

    _registry(monkeypatch, answer)
    _, results = _scan(tmp_path, {"package.json": _npm(10)})

    (note,) = results
    assert "2 dependencies" in note["message"]["text"]
    assert len(note["properties"]["dependencies"]) == 2


# --- when a host is given up -------------------------------------------------


def _latest(provider, name):
    try:
        return provider.latest_version(name)
    except DataUnavailable as exc:
        return exc.kind


def test_host_is_not_contacted_after_two_failures_in_a_row(monkeypatch):
    asked = _registry(monkeypatch, lambda host, number: TimeoutError("timed out"))
    budget = NetworkBudget()
    npm = NpmProvider(max_attempts=1, budget=budget)
    kinds = [_latest(npm, f"p{i}") for i in range(4)]

    assert kinds == ["timeout", "timeout", "skipped", "skipped"]
    assert asked["registry.npmjs.org"] == 2
    # Another host still has its chance.
    assert _latest(PyPIProvider(max_attempts=1, budget=budget), "p") == "timeout"


def test_an_answer_between_two_failures_keeps_the_host(monkeypatch):
    _registry(monkeypatch, lambda host, n: TimeoutError("timed out") if n % 2 else ANSWER)
    npm = NpmProvider(max_attempts=1)
    assert [_latest(npm, f"p{i}") for i in range(6)] == ["timeout", "1.0.0"] * 3


@pytest.mark.parametrize("answer", ["busy", "not-json", "too-large"])
def test_a_registry_that_answers_badly_is_still_asked(monkeypatch, answer):
    monkeypatch.setattr(_http, "MAX_RESPONSE_BYTES", 100)
    replies = {
        "busy": urllib.error.HTTPError("u", 500, "busy", {}, None),
        "not-json": b"<html>",
        "too-large": b"x" * 101,
    }
    asked = _registry(monkeypatch, lambda host, n: ANSWER if n == 5 else replies[answer])
    npm = NpmProvider()
    assert [_latest(npm, f"p{i}") for i in range(5)][-1] == "1.0.0"
    assert asked["registry.npmjs.org"] == 5


# --- the time that can be lost -----------------------------------------------


def test_a_slow_registry_that_answers_is_read_to_the_end(clock, monkeypatch):
    def answer(host, number):
        clock.wait(9)
        return ANSWER

    _registry(monkeypatch, answer)
    npm = NpmProvider()
    assert {_latest(npm, f"p{i}") for i in range(100)} == {"1.0.0"}
    assert clock.waited == 900


def test_lost_time_does_not_stop_a_registry_that_answers(silent, clock, monkeypatch):
    budget = NetworkBudget()
    probe = ReachabilityProvider(budget=budget)
    for i in range(50):
        with pytest.raises(DataUnavailable):
            probe.probe(f"https://h{i}.test/mcp")
    lost = clock.waited
    assert lost < LIMIT

    _registry(monkeypatch, lambda host, number: ANSWER)
    npm = NpmProvider(budget=budget)
    assert {_latest(npm, f"p{i}") for i in range(50)} == {"1.0.0"}
    with pytest.raises(DataUnavailable) as info:
        probe.probe("https://last.test/mcp")
    assert info.value.kind == "skipped"


def test_worst_case_stays_under_the_limit(silent, clock, monkeypatch):
    # Every registry fails one time out of two, as slowly as it can.
    lost = []

    def answer(host, number):
        if number % 2 == 0:
            return ANSWER
        clock.wait(30)
        lost.append(30)
        return TimeoutError("timed out")

    _registry(monkeypatch, answer)
    budget = NetworkBudget()
    options = {"budget": budget, "max_attempts": 1}
    pypi, npm, osv = PyPIProvider(**options), NpmProvider(**options), OSVProvider(**options)
    probe = ReachabilityProvider(budget=budget)
    for i in range(100):
        for call in (
            lambda: pypi.latest_version(f"p{i}"),  # noqa: B023 - called at once
            lambda: npm.latest_version(f"p{i}"),  # noqa: B023
            lambda: osv.get_vuln(f"p{i}"),  # noqa: B023
            lambda: probe.probe(f"https://h{i}.test/mcp"),  # noqa: B023
        ):
            try:
                call()
            except DataUnavailable:
                pass
    assert 200 <= clock.waited <= LIMIT


def test_time_lost_on_name_resolution_counts(clock, monkeypatch):
    def resolve(*args, **kwargs):
        clock.wait(10)
        raise socket.gaierror("no answer")

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    probe = ReachabilityProvider()
    for i in range(300):
        with pytest.raises(DataUnavailable):
            probe.probe(f"https://h{i}.test/mcp")
    assert clock.waited <= LIMIT
