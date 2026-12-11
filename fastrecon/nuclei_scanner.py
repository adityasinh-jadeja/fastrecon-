"""
FastRecon Nuclei integration.

Shells out to the `nuclei` engine (https://github.com/projectdiscovery/nuclei)
and runs its community template library (CVEs, default creds, exposed panels,
misconfigurations) against the live hosts FastRecon already discovered, then
normalizes the JSONL output into FastRecon's own alert format.

Design notes:
  - nuclei is an OPTIONAL external dependency. When the binary isn't installed
    the scan degrades to a no-op with an install hint — it never breaks a run.
  - We feed targets via stdin and read `-jsonl` from stdout, so there are no
    temp files to clean up.
  - nuclei is run in a thread-pool executor (not asyncio subprocess) to stay
    robust across platforms, including Windows and worker threads (the web UI
    runs scans in a background thread with its own event loop).
"""

import asyncio
import functools
import json
import shutil
import subprocess

# nuclei severity → FastRecon severity.
_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "unknown": "INFO",
}

# Severities surfaced by default. 'info' is dropped to cut noise; override via
# the min_severities argument if you want informational matches too.
DEFAULT_MIN_SEVERITIES = "critical,high,medium,low"

# Per-mode rate limit (requests/sec) and template concurrency.
_RATE_BY_MODE = {"light": "50", "normal": "150", "aggressive": "300"}
_CONCURRENCY_BY_MODE = {"light": "15", "normal": "25", "aggressive": "40"}


def nuclei_available():
    """Return the resolved `nuclei` binary path, or None if it isn't installed."""
    return shutil.which("nuclei")


def parse_nuclei_line(line):
    """
    Parse a single nuclei JSONL record into a FastRecon alert dict.

    Returns None for blank lines, malformed JSON, or non-object records, so the
    caller can simply filter falsy results.
    """
    if not line or not line.strip():
        return None
    try:
        data = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None

    info = data.get("info") or {}
    if not isinstance(info, dict):
        info = {}

    severity = _SEVERITY_MAP.get(str(info.get("severity", "")).lower(), "INFO")
    template_id = data.get("template-id") or data.get("templateID") or "unknown"
    name = info.get("name") or template_id
    matched = (
        data.get("matched-at")
        or data.get("matched")
        or data.get("host")
        or ""
    )
    description = info.get("description") or f"Nuclei template '{template_id}' matched."

    # Evidence: matcher name + any extracted values.
    evidence_parts = []
    if data.get("matcher-name"):
        evidence_parts.append(f"matcher: {data['matcher-name']}")
    extracted = data.get("extracted-results")
    if extracted:
        if isinstance(extracted, (list, tuple)):
            extracted = ", ".join(str(e) for e in extracted)
        evidence_parts.append(f"extracted: {extracted}")
    evidence = " | ".join(evidence_parts) or f"template: {template_id}"

    reference = info.get("reference")
    if isinstance(reference, (list, tuple)):
        reference = ", ".join(str(r) for r in reference)
    remediation = info.get("remediation")
    if not remediation:
        remediation = f"Review nuclei template '{template_id}'."
        if reference:
            remediation += f" References: {reference}"

    tags = info.get("tags")
    if isinstance(tags, (list, tuple)):
        tags = ", ".join(str(t) for t in tags)

    return {
        "severity": severity,
        "type": f"Nuclei: {name}",
        "asset": matched,
        "service": "Web Application",
        "details": description,
        "evidence": evidence,
        "remediation": remediation,
        # Template-verified signals are strong, but community templates vary in
        # strictness, so we mark them 'probable' rather than 'confirmed'.
        "confidence": "probable",
        "source": "nuclei",
        "template": template_id,
        "tags": tags or "",
    }


def _clean_targets(targets):
    """Return a de-duplicated, whitespace-trimmed list of non-empty targets."""
    clean = []
    seen = set()
    for t in targets or []:
        t = (t or "").strip()
        if t and t not in seen:
            seen.add(t)
            clean.append(t)
    return clean


def _build_args(binary, mode, min_severities, extra_args):
    """Assemble the nuclei command-line argument list."""
    args = [
        binary,
        "-jsonl",                 # machine-readable JSON lines on stdout
        "-silent",                # no banner / progress chrome
        "-no-color",
        "-disable-update-check",
        "-severity", min_severities,
        "-rate-limit", _RATE_BY_MODE.get(mode, "150"),
        "-concurrency", _CONCURRENCY_BY_MODE.get(mode, "25"),
    ]
    if mode == "light":
        # Keep light scans quick and safe: skip heavy/intrusive template classes.
        args += ["-exclude-tags", "fuzz,fuzzing,dos,intrusive"]
    if extra_args:
        args += list(extra_args)
    return args


async def run_nuclei_scan(
    targets,
    mode="normal",
    min_severities=DEFAULT_MIN_SEVERITIES,
    timeout=600,
    extra_args=None,
    binary=None,
):
    """
    Run nuclei against `targets` (URLs) and return a list of FastRecon alerts.

    Returns [] — never raises — when nuclei isn't installed, there are no
    targets, or the engine times out. nuclei runs in a thread-pool executor so
    it doesn't block the event loop.
    """
    binary = binary or nuclei_available()
    if not binary:
        print(
            "  [NUCLEI] nuclei binary not found — skipping template scan.\n"
            "           Install it from https://github.com/projectdiscovery/nuclei "
            "to enable CVE/misconfig templates."
        )
        return []

    clean = _clean_targets(targets)
    if not clean:
        return []

    args = _build_args(binary, mode, min_severities, extra_args)
    stdin_data = ("\n".join(clean) + "\n").encode()

    print(f"  [NUCLEI] Running the template engine against {len(clean)} target(s)...")

    loop = asyncio.get_event_loop()
    try:
        result = await loop.run_in_executor(
            None,
            functools.partial(
                subprocess.run,
                args,
                input=stdin_data,
                capture_output=True,
                timeout=timeout,
            ),
        )
    except subprocess.TimeoutExpired:
        print(f"  [NUCLEI] Timed out after {timeout}s — skipping nuclei results.")
        return []
    except (OSError, ValueError) as e:
        print(f"  [NUCLEI] Failed to run nuclei: {e}")
        return []

    stdout = result.stdout or b""
    if isinstance(stdout, bytes):
        stdout = stdout.decode(errors="replace")

    findings = []
    for line in stdout.splitlines():
        alert = parse_nuclei_line(line)
        if alert:
            findings.append(alert)

    print(f"  [NUCLEI] {len(findings)} finding(s) from the template library.")
    return findings
