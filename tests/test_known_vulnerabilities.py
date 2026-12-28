"""One flaw, one alert: OSV.dev lists the same flaw under several numbers."""

from __future__ import annotations

import hashlib
from dataclasses import replace

import pytest
from test_registry_rules import _dep, _FakeVulnProvider

from mcpsec.engine import RuleEngine
from mcpsec.model import RuleRegistry
from mcpsec.rules.dependency_registry import DEPKnownVulnerability
from mcpsec.sarif import SARIFWriter
from mcpsec.sources import DataUnavailable


def _record(*aliases, severity=None, cvss=None):
    record = {"aliases": list(aliases)}
    if severity:
        record["affected"] = [{"ecosystem_specific": {"severity": severity}}]
    if cvss:
        record["severity"] = [{"type": "CVSS_V3", "score": cvss}]
    return record


def _check(records, provider=None):
    provider = provider or _FakeVulnProvider([{"id": i} for i in records], records)
    return DEPKnownVulnerability(provider).check(_dep("flask", "==2.0.0", True))


@pytest.mark.parametrize("reverse", [False, True])
def test_records_that_name_each_other_give_one_alert(reverse):
    records = {
        "PYSEC-1": _record("CVE-1", "GHSA-a", cvss="CVSS:3.1/AV:N"),
        "GHSA-a": _record("CVE-1", "PYSEC-1", severity="HIGH"),
    }
    if reverse:
        records = dict(reversed(records.items()))
    (finding,) = _check(records)

    assert finding.level == "error"
    assert finding.properties["vuln_id"] == "GHSA-a"
    assert finding.properties["severity"] == "HIGH"
    assert finding.properties["aliases"] == ["CVE-1", "PYSEC-1"]
    for number in ("GHSA-a", "CVE-1", "PYSEC-1", "HIGH"):
        assert number in finding.message


def test_alias_chain_is_one_flaw():
    # The first and the last record share nothing: the middle one links them.
    (finding,) = _check(
        {"PYSEC-1": _record("CVE-1"), "GHSA-b": _record("CVE-2"), "OSV-3": _record("CVE-1", "CVE-2")}
    )
    assert finding.properties["vuln_id"] == "GHSA-b"
    assert finding.properties["aliases"] == ["CVE-1", "CVE-2", "OSV-3", "PYSEC-1"]


def test_distinct_flaws_stay_distinct():
    findings = _check({"GHSA-a": _record("CVE-1"), "GHSA-b": _record("CVE-2"), "GHSA-c": _record()})
    assert [f.properties["vuln_id"] for f in findings] == ["GHSA-a", "GHSA-b", "GHSA-c"]


def test_ghsa_known_only_as_an_alias_is_the_identifier():
    (finding,) = _check({"PYSEC-1": _record("CVE-1", "GHSA-a")})
    assert finding.properties["vuln_id"] == "GHSA-a"
    assert "PYSEC-1" in finding.message


def test_severity_comes_from_the_record_that_gives_one():
    (finding,) = _check({"GHSA-a": _record("CVE-1"), "PYSEC-1": _record("CVE-1", severity="LOW")})
    assert finding.properties["vuln_id"] == "GHSA-a"
    assert finding.properties["severity"] == "LOW"


@pytest.mark.parametrize("aliases", [None, "CVE-1", 5, [None, 5, {"a": 1}, ["x"], ""]])
def test_malformed_aliases_are_ignored(aliases):
    findings = _check({"GHSA-a": {"aliases": aliases}, "GHSA-b": {"aliases": aliases}})
    assert [f.properties["aliases"] for f in findings] == [[], []]


def test_unreadable_record_of_a_reported_flaw_adds_no_note():
    class Provider(_FakeVulnProvider):
        def get_vuln(self, vuln_id):
            if vuln_id != "GHSA-a":
                raise DataUnavailable("boom")
            return _record("PYSEC-1", severity="HIGH")

    findings = _check({}, Provider([{"id": i} for i in ("PYSEC-1", "GHSA-a", "PYSEC-2")]))
    assert [(f.level, "PYSEC-2" in f.message) for f in findings] == [("error", False), ("note", True)]


def test_a_flaw_announced_without_a_record_is_a_note():
    listed = [{"id": i} for i in ("GHSA-a", "PYSEC-2", "PYSEC-3")]
    alert, *notes = _check({}, _FakeVulnProvider(listed, {"GHSA-a": _record()}))
    assert (alert.level, alert.properties["vuln_id"]) == ("error", "GHSA-a")
    assert [(n.level, n.properties["vuln_id"]) for n in notes] == [
        ("note", "PYSEC-2"),
        ("note", "PYSEC-3"),
    ]
    for note in notes:
        assert note.properties["vuln_id"] in note.message
        assert '"flask" version "2.0.0"' in note.message
        assert note.properties["data_unavailable"] is True
    assert notes[0].fingerprint != notes[1].fingerprint


def test_a_missing_record_of_a_reported_flaw_adds_no_note():
    listed = [{"id": i} for i in ("PYSEC-1", "GHSA-a")]
    (finding,) = _check({}, _FakeVulnProvider(listed, {"GHSA-a": _record("PYSEC-1")}))
    assert finding.level == "error"


# --- The severity is a word -----------------------------------------------------

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"


def test_severity_of_a_github_record_is_shown_in_words():
    record = {**_record(cvss=VECTOR), "database_specific": {"severity": "HIGH"}}
    (finding,) = _check({"GHSA-a": record})
    assert "(HIGH)" in finding.message
    assert VECTOR not in finding.message
    assert finding.properties["severity"] == "HIGH"
    assert finding.properties["cvss"] == VECTOR


def test_a_vector_alone_is_not_a_severity():
    (finding,) = _check({"PYSEC-1": _record(cvss=VECTOR)})
    assert "(severity unavailable)" in finding.message
    assert finding.properties["severity"] is None
    assert finding.properties["cvss"] == VECTOR


def test_the_word_and_the_vector_may_come_from_two_records():
    records = {
        "GHSA-a": {"aliases": ["PYSEC-1"], "database_specific": {"severity": "moderate"}},
        "PYSEC-1": _record("GHSA-a", cvss=VECTOR),
    }
    (finding,) = _check(records)
    assert (finding.properties["severity"], finding.properties["cvss"]) == ("MODERATE", VECTOR)


@pytest.mark.parametrize("severity", [None, 7, ["HIGH"], {"a": 1}, "", VECTOR])
def test_a_malformed_severity_is_ignored(severity):
    record = {
        "database_specific": {"severity": severity},
        "affected": [{"ecosystem_specific": {"severity": severity}}, None],
        "severity": [None, {"score": severity if severity != VECTOR else 5}],
    }
    (finding,) = _check({"GHSA-a": record})
    assert "(severity unavailable)" in finding.message
    assert finding.properties["cvss"] is None


# --- GitHub tells two alerts apart by ``primaryLocationLineHash`` -------------------


def _fingerprints(records, *targets):
    rule = DEPKnownVulnerability(_FakeVulnProvider([{"id": i} for i in records], records))
    registry = RuleRegistry()
    registry.register(rule)
    report = SARIFWriter().render(RuleEngine(registry).run(targets), registry)
    return [result["partialFingerprints"] for result in report["runs"][0]["results"]]


def _at_line(target, line):
    return replace(target, location=replace(target.location, start_line=line))


FLAWS = {f"GHSA-{letter}": _record() for letter in "abc"}
FLASK = _dep("flask", "==2.0.0", True)


def test_each_flaw_of_a_line_has_its_own_fingerprint():
    found = _fingerprints(FLAWS, FLASK)
    assert len({each["primaryLocationLineHash"] for each in found}) == 3
    assert len({each["primary"] for each in found}) == 3


def test_the_fingerprint_of_a_flaw_does_not_depend_on_what_is_around():
    before = _fingerprints(FLAWS, FLASK)
    assert _fingerprints(dict(reversed(FLAWS.items())), FLASK) == before
    assert _fingerprints(FLAWS, _at_line(FLASK, 40)) == before
    assert _fingerprints(FLAWS, _dep("flask", "==2.0.1", True)) == before
    assert _fingerprints({"GHSA-b": _record("CVE-9")}, FLASK) == before[1:2]


def test_the_same_flaw_declared_twice_or_in_another_package_is_another_alert():
    twice = _fingerprints(FLAWS, FLASK, _at_line(FLASK, 40), _dep("flask-fork", "==2.0.0", True))
    assert len({each["primaryLocationLineHash"] for each in twice}) == 9


def test_other_fingerprints_do_not_change():
    class Down(_FakeVulnProvider):
        def query_vulns(self, queries):
            raise DataUnavailable("boom")

    (note,) = _check({}, Down([], {}))
    report = SARIFWriter().render([note], RuleRegistry())
    # What 0.2.0 computes: rule, path, line, snippet.
    parts = (note.rule_id, note.location.path, note.location.start_line, note.location.snippet)
    text = "".join(f"{part}\0" for part in parts)
    assert report["runs"][0]["results"][0]["partialFingerprints"] == {
        "primary": hashlib.sha256(text.encode()).hexdigest()
    }
