"""OSV.dev pagination always ends, whatever the service announces."""

from __future__ import annotations

import io
import json
import urllib.request

import pytest
from test_network_budget import _scan

from mcpsec.sources import DataUnavailable, OSVProvider

QUERY = {"package": {"name": "flask", "ecosystem": "PyPI"}, "version": "2.0.0"}


def _pages(monkeypatch, token):
    """Every page announces ``token(page number)``. Returns the requests received."""
    requests = []

    def urlopen(request, **kwargs):
        if "querybatch" not in request.full_url:
            return io.BytesIO(b'{"info": {"version": "2.0.0"}}')
        requests.append(json.loads(request.data))
        assert len(requests) < 1000, "endless pagination"
        result = {"vulns": [{"id": f"V-{len(requests)}"}], "next_page_token": token(len(requests))}
        return io.BytesIO(json.dumps({"results": [result]}).encode())

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return requests


ENDLESS = {
    "same-page": lambda number: "x",
    "two-pages-in-turn": lambda number: "ab"[number % 2],
    "always-a-new-page": str,
}


@pytest.mark.parametrize("token", ENDLESS.values(), ids=ENDLESS)
def test_endless_pagination_is_unavailable(monkeypatch, token):
    requests = _pages(monkeypatch, token)
    with pytest.raises(DataUnavailable) as info:
        OSVProvider().query_vulns([QUERY])
    assert info.value.kind == "malformed"
    assert len(requests) <= 20


def test_long_but_finite_pagination_is_read(monkeypatch):
    _pages(monkeypatch, lambda number: str(number) if number < 20 else None)
    assert len(OSVProvider().query_vulns([QUERY])) == 20


def test_endless_pagination_becomes_one_note(monkeypatch, tmp_path):
    _pages(monkeypatch, str)
    manifest = "flask==2.0.0\ndjango==2.0.0\n"
    code, results = _scan(tmp_path, {"requirements.txt": manifest})

    assert code == 0
    (note,) = [r for r in results if r["ruleId"] == "DEP-known-vulnerability"]
    assert note["level"] == "note"
    assert "2 dependencies" in note["message"]["text"]


INCOMPLETE = {
    "nothing": [],
    "one of two": [{}],
    "too many": [{}, {}, {}],
    "not an object": [{}, None],
    "flaws that are not a list": [{}, {"vulns": "V-1"}],
    "a flaw without a number": [{}, {"vulns": [{"modified": "x"}]}],
}


@pytest.mark.parametrize("results", INCOMPLETE.values(), ids=INCOMPLETE)
def test_an_answer_that_does_not_match_the_request_is_unavailable(monkeypatch, results):
    answer = json.dumps({"results": results}).encode()
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: io.BytesIO(answer))
    with pytest.raises(DataUnavailable) as info:
        OSVProvider().query_vulns([QUERY, QUERY])
    assert info.value.kind == "malformed"


@pytest.mark.parametrize("answer", [{}, {"vulns": []}, {"vulns": None}])
def test_an_answer_without_flaw_is_an_answer(monkeypatch, answer):
    body = json.dumps({"results": [answer]}).encode()
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: io.BytesIO(body))
    assert OSVProvider().query_vulns([QUERY]) == []


def test_a_short_answer_becomes_a_note(monkeypatch, tmp_path):
    def urlopen(request, **kwargs):
        osv = "querybatch" in request.full_url
        return io.BytesIO(b'{"results": []}' if osv else b'{"info": {"version": "2.0.0"}}')

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    code, results = _scan(tmp_path, {"requirements.txt": "flask==2.0.0\n"})
    assert code == 0
    (note,) = [r for r in results if r["ruleId"] == "DEP-known-vulnerability"]
    assert note["level"] == "note"
    assert "not fully checked for known vulnerabilities" in note["message"]["text"]
