"""
Tests for fastrecon.nuclei_scanner — nuclei engine integration.

These never invoke the real nuclei binary: the subprocess call is mocked, and
the missing-binary path is exercised explicitly, so the suite runs anywhere.
"""

import json
import subprocess
import types

import pytest

from fastrecon import nuclei_scanner
from fastrecon.nuclei_scanner import (
    _clean_targets,
    parse_nuclei_line,
    run_nuclei_scan,
)


def _jsonl(record):
    return json.dumps(record)


class TestParseNucleiLine:
    def test_full_record_maps_to_alert(self):
        line = _jsonl({
            "template-id": "CVE-2021-44228",
            "info": {
                "name": "Apache Log4j RCE",
                "severity": "critical",
                "description": "Log4Shell remote code execution",
                "tags": ["cve", "rce"],
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
            },
            "host": "http://t.com",
            "matched-at": "http://t.com/api",
            "matcher-name": "status",
            "extracted-results": ["jndi:ldap"],
        })
        alert = parse_nuclei_line(line)
        assert alert["severity"] == "CRITICAL"
        assert alert["type"] == "Nuclei: Apache Log4j RCE"
        assert alert["asset"] == "http://t.com/api"
        assert alert["source"] == "nuclei"
        assert alert["template"] == "CVE-2021-44228"
        assert alert["confidence"] == "probable"
        assert "matcher: status" in alert["evidence"]
        assert "jndi:ldap" in alert["evidence"]
        assert "cve, rce" == alert["tags"]

    @pytest.mark.parametrize("nuclei_sev,expected", [
        ("critical", "CRITICAL"),
        ("high", "HIGH"),
        ("medium", "MEDIUM"),
        ("low", "LOW"),
        ("info", "INFO"),
        ("unknown", "INFO"),
        ("weird-value", "INFO"),
    ])
    def test_severity_mapping(self, nuclei_sev, expected):
        line = _jsonl({"template-id": "x", "info": {"severity": nuclei_sev}})
        assert parse_nuclei_line(line)["severity"] == expected

    def test_falls_back_to_template_id_for_name(self):
        line = _jsonl({"template-id": "exposed-env", "info": {"severity": "low"}})
        alert = parse_nuclei_line(line)
        assert alert["type"] == "Nuclei: exposed-env"

    def test_remediation_uses_reference_when_no_remediation(self):
        line = _jsonl({
            "template-id": "t1",
            "info": {"severity": "low", "reference": ["https://ref"]},
        })
        alert = parse_nuclei_line(line)
        assert "https://ref" in alert["remediation"]

    @pytest.mark.parametrize("bad", ["", "   ", "\n", "not json", "[1,2,3]", "\"str\"", "42"])
    def test_malformed_lines_return_none(self, bad):
        assert parse_nuclei_line(bad) is None


class TestCleanTargets:
    def test_dedupes_and_trims(self):
        out = _clean_targets(["  http://a  ", "http://a", "", None, "http://b"])
        assert out == ["http://a", "http://b"]

    def test_empty(self):
        assert _clean_targets([]) == []
        assert _clean_targets(None) == []


class TestRunNucleiScan:
    @pytest.mark.asyncio
    async def test_missing_binary_is_graceful(self, monkeypatch):
        monkeypatch.setattr(nuclei_scanner, "nuclei_available", lambda: None)
        result = await run_nuclei_scan(["http://t.com"], mode="normal")
        assert result == []

    @pytest.mark.asyncio
    async def test_no_targets_returns_empty(self, monkeypatch):
        monkeypatch.setattr(nuclei_scanner, "nuclei_available", lambda: "/usr/bin/nuclei")
        result = await run_nuclei_scan([], mode="normal")
        assert result == []

    @pytest.mark.asyncio
    async def test_parses_mocked_nuclei_output(self, monkeypatch):
        monkeypatch.setattr(nuclei_scanner, "nuclei_available", lambda: "/usr/bin/nuclei")
        stdout = (
            _jsonl({"template-id": "a", "info": {"name": "A", "severity": "high"},
                    "matched-at": "http://t.com/a"}) + "\n"
            + "garbage-not-json\n"
            + _jsonl({"template-id": "b", "info": {"name": "B", "severity": "low"},
                      "matched-at": "http://t.com/b"}) + "\n"
        )

        def fake_run(*args, **kwargs):
            return types.SimpleNamespace(stdout=stdout.encode(), stderr=b"", returncode=0)

        monkeypatch.setattr(subprocess, "run", fake_run)
        result = await run_nuclei_scan(["http://t.com"], mode="aggressive")
        assert [a["type"] for a in result] == ["Nuclei: A", "Nuclei: B"]
        assert result[0]["severity"] == "HIGH"
        assert result[1]["severity"] == "LOW"

    @pytest.mark.asyncio
    async def test_timeout_is_graceful(self, monkeypatch):
        monkeypatch.setattr(nuclei_scanner, "nuclei_available", lambda: "/usr/bin/nuclei")

        def fake_run(*args, **kwargs):
            raise subprocess.TimeoutExpired(cmd="nuclei", timeout=1)

        monkeypatch.setattr(subprocess, "run", fake_run)
        result = await run_nuclei_scan(["http://t.com"], mode="normal", timeout=1)
        assert result == []
