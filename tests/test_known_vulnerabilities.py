"""One flaw, one alert: OSV.dev lists the same flaw under several numbers."""

from __future__ import annotations

import pytest
from test_registry_rules import _dep, _FakeVulnProvider

from mcpsec.rules.dependency_registry import DEPKnownVulnerability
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
