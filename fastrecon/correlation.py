"""
FastRecon finding correlation, de-duplication, and priority ranking.

Findings now arrive from several engines — built-in checks, parameter
injection, 401/403 bypass probing, exposure checks, header analysis, and the
nuclei template library — so the same real issue can be reported more than
once. This module:

  1. Collapses *identical* findings into one, unioning their sources and
     evidence and recording how many engines corroborated it.
  2. Assigns each finding a single ordinal PRIORITY so a hunter can work the
     list top-down.

Two deliberate design choices, both aimed at NOT losing real findings:

  * De-dup is conservative. The key is (type, asset, signal) where `signal`
    discriminates distinct issues of the same type on the same asset (e.g.
    two different missing security headers, or two nuclei templates). We would
    rather under-merge (keep two copies of the same thing) than over-merge
    (silently drop a real, distinct finding).

  * Priority is NOT severity * confidence. Multiplying ordinal scores is
    unsound (per EPSS/CVSS guidance), so severity sets the band (hundreds
    place) and confidence + corroboration only break ties *within* that band —
    a CRITICAL can never rank below a HIGH.
"""

import re

from fastrecon.confidence import CONFIRMED, NEEDS_REVIEW, PROBABLE

_SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
_CONFIDENCE_RANK = {CONFIRMED: 3, PROBABLE: 2, NEEDS_REVIEW: 1}

# Within-band tie-breakers. Their combined maximum (40 + 30 = 70) stays below
# 100 so they can never push a finding into a higher severity band.
_CONFIDENCE_BONUS = {CONFIRMED: 40, PROBABLE: 20, NEEDS_REVIEW: 0}
_CORROBORATION_STEP = 10
_MAX_CORROBORATION_BONUS = 30

_PARAM_RE = re.compile(r"Parameter:\s*([^\s|]+)")


def _norm(value):
    """Lower-case, collapse whitespace; None -> ''."""
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def _param_of(finding):
    """The injected parameter named in evidence, if any (keeps XSS on ?a
    separate from XSS on ?b)."""
    m = _PARAM_RE.search(finding.get("evidence", "") or "")
    return m.group(1).lower() if m else ""


def _signal(finding):
    """A discriminator distinguishing findings of the same type on the same
    asset. Prefers the most stable identifier available."""
    if finding.get("template"):          # nuclei template id
        return _norm(finding["template"])
    param = _param_of(finding)
    if param:
        return param
    # Fall back to normalized evidence, then details — this is what keeps the
    # several "Missing Security Header" alerts (one per header) distinct.
    return _norm(finding.get("evidence") or finding.get("details"))


def _dedup_key(finding):
    """Hash-style key. Asset is always included, so an issue on one host never
    merges with the same issue on another."""
    return (_norm(finding.get("type")), _norm(finding.get("asset")), _signal(finding))


def _severity_rank(finding):
    return _SEVERITY_RANK.get((finding.get("severity") or "").upper(), 1)


def _confidence_rank(finding):
    return _CONFIDENCE_RANK.get(finding.get("confidence"), 1)


def _sources_of(finding):
    out = set()
    if finding.get("source"):
        out.add(finding["source"])
    for s in finding.get("sources", []) or []:
        if s:
            out.add(s)
    return out


def _merge_into(primary, extra):
    """Fold a duplicate `extra` into `primary` in place, without losing signal."""
    # Keep the higher severity.
    if _severity_rank(extra) > _severity_rank(primary):
        primary["severity"] = extra.get("severity", primary.get("severity"))
    # Keep the higher confidence — never claim MORE confidence than some source
    # actually assigned (no inventing certainty from corroboration).
    if _confidence_rank(extra) > _confidence_rank(primary):
        primary["confidence"] = extra.get("confidence", primary.get("confidence"))
    # Union sources.
    sources = _sources_of(primary) | _sources_of(extra)
    if sources:
        primary["sources"] = sorted(sources)
    # Union evidence, bounded so it can't grow without limit.
    ev_p = primary.get("evidence", "") or ""
    ev_e = extra.get("evidence", "") or ""
    if ev_e and ev_e not in ev_p:
        primary["evidence"] = (f"{ev_p} || {ev_e}" if ev_p else ev_e)[:500]
    primary["corroborations"] = primary.get("corroborations", 1) + 1


def correlate_findings(findings):
    """Collapse duplicate findings (same type+asset+signal) into one.

    Returns a NEW list, preserving first-seen order. Surviving primary dicts
    are mutated to carry `sources`, `corroborations`, and unioned evidence.
    """
    merged = {}
    order = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        key = _dedup_key(f)
        if key in merged:
            _merge_into(merged[key], f)
        else:
            f.setdefault("corroborations", 1)
            if "sources" not in f and f.get("source"):
                f["sources"] = [f["source"]]
            merged[key] = f
            order.append(key)
    return [merged[k] for k in order]


def assign_priority(finding):
    """Ordinal priority score. Severity dominates (×100 band); confidence and
    corroboration break ties within the band."""
    base = _severity_rank(finding) * 100
    conf_bonus = _CONFIDENCE_BONUS.get(finding.get("confidence"), 0)
    extra_sources = max(0, finding.get("corroborations", 1) - 1)
    corrob_bonus = min(extra_sources * _CORROBORATION_STEP, _MAX_CORROBORATION_BONUS)
    return base + conf_bonus + corrob_bonus


def prioritize(findings):
    """Set finding['priority'] on each dict and return the list sorted highest
    priority first (stable within equal priorities)."""
    dicts = [f for f in findings if isinstance(f, dict)]
    for f in dicts:
        f["priority"] = assign_priority(f)
    return sorted(dicts, key=lambda f: f.get("priority", 0), reverse=True)


def correlate_and_prioritize(findings):
    """De-duplicate/correlate, then assign priority and sort. One call for the
    engine to use at the end of a scan."""
    return prioritize(correlate_findings(findings))
