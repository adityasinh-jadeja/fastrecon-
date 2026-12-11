"""
Tests for fastrecon.correlation — finding de-duplication + priority ranking.

Includes an explicit regression guard: the several "Missing Security Header"
alerts (same type + same asset, distinguished only by evidence) must NOT
collapse into one. Over-merging would silently drop real findings.
"""

from fastrecon.correlation import (
    assign_priority,
    correlate_and_prioritize,
    correlate_findings,
    prioritize,
)


def _f(type_, asset, severity="MEDIUM", confidence="probable", evidence="",
       details="", source=None, template=None):
    f = {
        "type": type_, "asset": asset, "severity": severity,
        "confidence": confidence, "evidence": evidence, "details": details,
    }
    if source:
        f["source"] = source
    if template:
        f["template"] = template
    return f


class TestCorrelateFindings:
    def test_identical_findings_merge(self):
        a = _f("Reflected XSS", "http://t.com/x", evidence="Parameter: q", source="builtin")
        b = _f("Reflected XSS", "http://t.com/x", evidence="Parameter: q", source="nuclei")
        out = correlate_findings([a, b])
        assert len(out) == 1
        assert out[0]["corroborations"] == 2
        assert out[0]["sources"] == ["builtin", "nuclei"]

    def test_missing_header_alerts_do_not_collapse(self):
        # REGRESSION GUARD: same type + same asset, different header in evidence.
        url = "http://t.com"
        alerts = [
            _f("Missing Security Header", url, evidence="Header 'Content-Security-Policy' not present"),
            _f("Missing Security Header", url, evidence="Header 'Strict-Transport-Security' not present"),
            _f("Missing Security Header", url, evidence="Header 'X-Frame-Options' not present"),
        ]
        out = correlate_findings(alerts)
        assert len(out) == 3

    def test_different_assets_never_merge(self):
        a = _f("Clickjacking", "http://a.com", evidence="X-Frame-Options missing")
        b = _f("Clickjacking", "http://b.com", evidence="X-Frame-Options missing")
        assert len(correlate_findings([a, b])) == 2

    def test_different_nuclei_templates_do_not_merge(self):
        a = _f("Nuclei: A", "http://t.com", template="cve-2021-1", source="nuclei")
        b = _f("Nuclei: B", "http://t.com", template="cve-2021-2", source="nuclei")
        assert len(correlate_findings([a, b])) == 2

    def test_same_template_and_asset_merge(self):
        a = _f("Nuclei: A", "http://t.com", template="cve-2021-1", source="nuclei")
        b = _f("Nuclei: A", "http://t.com", template="cve-2021-1", source="nuclei")
        out = correlate_findings([a, b])
        assert len(out) == 1
        assert out[0]["corroborations"] == 2

    def test_merge_keeps_higher_severity_and_confidence(self):
        a = _f("SQL Injection", "http://t.com/x", severity="LOW", confidence="needs-review",
               evidence="Parameter: id")
        b = _f("SQL Injection", "http://t.com/x", severity="HIGH", confidence="confirmed",
               evidence="Parameter: id")
        out = correlate_findings([a, b])
        assert len(out) == 1
        assert out[0]["severity"] == "HIGH"
        assert out[0]["confidence"] == "confirmed"

    def test_evidence_is_unioned(self):
        a = _f("CORS Misconfiguration", "http://t.com", evidence="ACAO: *")
        b = _f("CORS Misconfiguration", "http://t.com", evidence="ACAO: *")
        # Identical evidence -> same signal -> merge, evidence not duplicated.
        out = correlate_findings([a, b])
        assert out[0]["evidence"] == "ACAO: *"

    def test_non_dict_inputs_ignored(self):
        out = correlate_findings([None, "x", _f("Clickjacking", "http://t.com", evidence="e")])
        assert len(out) == 1


class TestPriority:
    def test_severity_dominates_confidence(self):
        crit_weak = _f("X", "http://t.com", severity="CRITICAL", confidence="needs-review", evidence="1")
        high_strong = _f("Y", "http://t.com", severity="HIGH", confidence="confirmed", evidence="2")
        assert assign_priority(crit_weak) > assign_priority(high_strong)

    def test_confidence_breaks_ties_within_band(self):
        confirmed = _f("X", "http://t.com", severity="HIGH", confidence="confirmed", evidence="1")
        probable = _f("Y", "http://t.com", severity="HIGH", confidence="probable", evidence="2")
        assert assign_priority(confirmed) > assign_priority(probable)

    def test_corroboration_bonus_capped_and_within_band(self):
        f = _f("X", "http://t.com", severity="HIGH", confidence="confirmed", evidence="1")
        f["corroborations"] = 99  # huge
        high_max = assign_priority(f)
        crit_min = assign_priority(
            _f("Y", "http://t.com", severity="CRITICAL", confidence="needs-review", evidence="2")
        )
        # Even maxed-out HIGH stays below the weakest CRITICAL.
        assert high_max < crit_min

    def test_prioritize_sorts_desc_and_sets_priority(self):
        low = _f("A", "http://t.com", severity="LOW", evidence="1")
        crit = _f("B", "http://t.com", severity="CRITICAL", evidence="2")
        med = _f("C", "http://t.com", severity="MEDIUM", evidence="3")
        out = prioritize([low, crit, med])
        assert [f["severity"] for f in out] == ["CRITICAL", "MEDIUM", "LOW"]
        assert all("priority" in f for f in out)


class TestCorrelateAndPrioritize:
    def test_end_to_end(self):
        alerts = [
            _f("Reflected XSS", "http://t.com/x", severity="HIGH", evidence="Parameter: q", source="builtin"),
            _f("Reflected XSS", "http://t.com/x", severity="HIGH", evidence="Parameter: q", source="nuclei"),
            _f("Clickjacking", "http://t.com", severity="MEDIUM", evidence="XFO missing"),
        ]
        out = correlate_and_prioritize(alerts)
        assert len(out) == 2                     # the two XSS merged
        assert out[0]["type"] == "Reflected XSS"  # HIGH ranks above MEDIUM
        assert out[0]["corroborations"] == 2
