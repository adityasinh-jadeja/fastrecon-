"""
FastRecon Discovery — passive subdomain enumeration from multiple sources.

Free OSINT APIs (no key): crt.sh, HackerTarget, AlienVault OTX, URLScan.io,
RapidDNS, Web Archive. Optional key-based APIs (skipped gracefully when the
key env var is unset): VirusTotal, SecurityTrails, Shodan. Optional CLI tools
(skipped gracefully when not installed): Subfinder, Amass.

Reliability:
  * Every HTTP source fetches through `_get_with_retry`, which retries only
    transient failures (HTTP 429 / 5xx / timeouts), honors a `Retry-After`
    header when present, and otherwise backs off exponentially with full
    jitter so flaky sources don't drop out of a scan on a single blip.
  * Sources never raise into the pipeline — any failure yields an empty set
    plus a log line, and `run_discovery` isolates each source with
    `return_exceptions=True`.
"""

import asyncio
import json
import os
import random
import re
import shutil

from fastrecon.config import DISCOVERY_TIMEOUT

# ── Retry policy ────────────────────────────────────────────────────────────
_MAX_RETRIES = 2                                   # total attempts = 1 + retries
_BACKOFF_BASE = 0.5                                # seconds
_BACKOFF_CAP = 8.0                                 # seconds, ceiling per wait
_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})


def _parse_retry_after(value):
    """Parse a Retry-After header. Supports the delta-seconds form; the
    HTTP-date form is ignored (None -> fall back to jittered backoff)."""
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except (ValueError, TypeError):
        return None


async def _backoff_sleep(attempt, retry_after=None):
    """Sleep before a retry. Honors Retry-After when given (capped); otherwise
    full-jitter exponential backoff: random(0, min(cap, base * 2**attempt))."""
    if retry_after is not None:
        delay = min(retry_after, _BACKOFF_CAP)
    else:
        ceiling = min(_BACKOFF_CAP, _BACKOFF_BASE * (2 ** attempt))
        delay = random.uniform(0, ceiling)
    await asyncio.sleep(delay)


async def _get_with_retry(session, url, headers=None, timeout=DISCOVERY_TIMEOUT,
                          max_retries=_MAX_RETRIES):
    """GET `url`, retrying transient failures. Returns (status, text).

    Returns (status, text) for any response that is not retried (including
    non-retryable 4xx), and (None, None) when the request ultimately fails
    (timeout/connection error, or retries exhausted on a 5xx/429).
    """
    for attempt in range(max_retries + 1):
        try:
            async with session.get(url, headers=headers, timeout=timeout) as resp:
                status = resp.status
                if status in _RETRYABLE_STATUS and attempt < max_retries:
                    retry_after = _parse_retry_after(resp.headers.get("Retry-After"))
                    await _backoff_sleep(attempt, retry_after)
                    continue
                return status, await resp.text()
        except asyncio.TimeoutError:
            if attempt < max_retries:
                await _backoff_sleep(attempt)
                continue
            return None, None
        except Exception:
            return None, None
    return None, None


def _clean_sub(name, target):
    """Normalize a hostname and keep it only if it's in-scope for target."""
    name = (name or "").strip().lower().rstrip(".")
    if name and name.endswith(target) and "*" not in name:
        return name
    return None


# ── Free OSINT sources (no API key) ─────────────────────────────────────────

async def discover_crtsh(session, target):
    """Query crt.sh certificate transparency logs for subdomains."""
    subdomains = set()
    url = f"https://crt.sh/?q=%25.{target}&output=json"
    print("  [crt.sh] Querying certificate transparency logs...")
    status, text = await _get_with_retry(session, url)
    if status == 200 and text:
        try:
            for entry in json.loads(text):
                for raw in entry.get("name_value", "").split("\n"):
                    name = _clean_sub(raw, target)
                    if name:
                        subdomains.add(name)
            print(f"  [crt.sh] Found {len(subdomains)} subdomains")
        except (ValueError, TypeError):
            print("  [crt.sh] Could not parse response")
    elif status:
        print(f"  [crt.sh] Returned status {status}")
    else:
        print("  [crt.sh] Request failed")
    return subdomains


async def discover_hackertarget(session, target):
    """Query HackerTarget API for subdomains (free, no API key)."""
    subdomains = set()
    url = f"https://api.hackertarget.com/hostsearch/?q={target}"
    print("  [HackerTarget] Querying host search API...")
    status, text = await _get_with_retry(session, url)
    if status == 200 and text:
        if "error" not in text.lower() and "API count" not in text:
            for line in text.strip().split("\n"):
                parts = line.split(",")
                if parts:
                    name = _clean_sub(parts[0], target)
                    if name:
                        subdomains.add(name)
            print(f"  [HackerTarget] Found {len(subdomains)} subdomains")
        else:
            print("  [HackerTarget] API limit reached or error")
    elif status:
        print(f"  [HackerTarget] Returned status {status}")
    else:
        print("  [HackerTarget] Request failed")
    return subdomains


async def discover_alienvault(session, target):
    """Query AlienVault OTX for subdomains (free, no API key)."""
    subdomains = set()
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{target}/passive_dns"
    print("  [AlienVault OTX] Querying passive DNS...")
    status, text = await _get_with_retry(session, url)
    if status == 200 and text:
        try:
            for record in json.loads(text).get("passive_dns", []):
                name = _clean_sub(record.get("hostname", ""), target)
                if name:
                    subdomains.add(name)
            print(f"  [AlienVault OTX] Found {len(subdomains)} subdomains")
        except (ValueError, TypeError):
            print("  [AlienVault OTX] Could not parse response")
    elif status:
        print(f"  [AlienVault OTX] Returned status {status}")
    else:
        print("  [AlienVault OTX] Request failed")
    return subdomains


async def discover_urlscan(session, target):
    """Query URLScan.io for subdomains (free, no API key)."""
    subdomains = set()
    url = f"https://urlscan.io/api/v1/search/?q=domain:{target}&size=100"
    print("  [URLScan.io] Querying URL scan database...")
    status, text = await _get_with_retry(session, url)
    if status == 200 and text:
        try:
            for result in json.loads(text).get("results", []):
                name = _clean_sub(result.get("page", {}).get("domain", ""), target)
                if name:
                    subdomains.add(name)
            print(f"  [URLScan.io] Found {len(subdomains)} subdomains")
        except (ValueError, TypeError):
            print("  [URLScan.io] Could not parse response")
    elif status:
        print(f"  [URLScan.io] Returned status {status}")
    else:
        print("  [URLScan.io] Request failed")
    return subdomains


async def discover_rapiddns(session, target):
    """Query RapidDNS for subdomains (free, no API key)."""
    subdomains = set()
    url = f"https://rapiddns.io/subdomain/{target}?full=1"
    print("  [RapidDNS] Querying subdomain database...")
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    status, text = await _get_with_retry(session, url, headers=headers)
    if status == 200 and text:
        pattern = re.compile(
            r'<td>([a-zA-Z0-9._-]+\.' + re.escape(target) + r')</td>',
            re.IGNORECASE,
        )
        for match in pattern.finditer(text):
            name = _clean_sub(match.group(1), target)
            if name:
                subdomains.add(name)
        print(f"  [RapidDNS] Found {len(subdomains)} subdomains")
    elif status:
        print(f"  [RapidDNS] Returned status {status}")
    else:
        print("  [RapidDNS] Request failed")
    return subdomains


async def discover_webarchive(session, target):
    """Query Wayback Machine/Web Archive for historical subdomains."""
    subdomains = set()
    url = (
        f"https://web.archive.org/cdx/search/cdx?url=*.{target}"
        "&output=json&fl=original&collapse=urlkey&limit=200"
    )
    print("  [WebArchive] Querying Wayback Machine...")
    status, text = await _get_with_retry(session, url, timeout=DISCOVERY_TIMEOUT + 10)
    if status == 200 and text:
        try:
            for entry in json.loads(text):
                if isinstance(entry, list) and entry:
                    match = re.search(r'https?://([^/]+)', entry[0])
                    if match:
                        name = _clean_sub(match.group(1).split(":")[0], target)
                        if name:
                            subdomains.add(name)
            print(f"  [WebArchive] Found {len(subdomains)} subdomains")
        except (ValueError, TypeError):
            print("  [WebArchive] Could not parse response")
    elif status:
        print(f"  [WebArchive] Returned status {status}")
    else:
        print("  [WebArchive] Request failed")
    return subdomains


# ── Optional key-based sources (skipped gracefully without a key) ────────────

async def discover_virustotal(session, target):
    """Query VirusTotal v3 subdomains relationship. Needs VIRUSTOTAL_API_KEY."""
    subdomains = set()
    key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        print("  [VirusTotal] No API key (set VIRUSTOTAL_API_KEY) — skipping")
        return subdomains
    url = f"https://www.virustotal.com/api/v3/domains/{target}/subdomains?limit=40"
    print("  [VirusTotal] Querying subdomains relationship...")
    status, text = await _get_with_retry(session, url, headers={"x-apikey": key})
    if status == 200 and text:
        try:
            for item in json.loads(text).get("data", []):
                name = _clean_sub(item.get("id", ""), target)
                if name:
                    subdomains.add(name)
            print(f"  [VirusTotal] Found {len(subdomains)} subdomains")
        except (ValueError, TypeError):
            print("  [VirusTotal] Could not parse response")
    elif status in (401, 403):
        print("  [VirusTotal] API key rejected (401/403)")
    elif status:
        print(f"  [VirusTotal] Returned status {status}")
    else:
        print("  [VirusTotal] Request failed")
    return subdomains


async def discover_securitytrails(session, target):
    """Query SecurityTrails subdomains. Needs SECURITYTRAILS_API_KEY."""
    subdomains = set()
    key = os.environ.get("SECURITYTRAILS_API_KEY")
    if not key:
        print("  [SecurityTrails] No API key (set SECURITYTRAILS_API_KEY) — skipping")
        return subdomains
    url = f"https://api.securitytrails.com/v1/domain/{target}/subdomains?children_only=false"
    print("  [SecurityTrails] Querying subdomains...")
    status, text = await _get_with_retry(session, url, headers={"APIKEY": key})
    if status == 200 and text:
        try:
            for prefix in json.loads(text).get("subdomains", []):
                name = _clean_sub(f"{prefix}.{target}", target)
                if name:
                    subdomains.add(name)
            print(f"  [SecurityTrails] Found {len(subdomains)} subdomains")
        except (ValueError, TypeError):
            print("  [SecurityTrails] Could not parse response")
    elif status in (401, 403):
        print("  [SecurityTrails] API key rejected (401/403)")
    elif status:
        print(f"  [SecurityTrails] Returned status {status}")
    else:
        print("  [SecurityTrails] Request failed")
    return subdomains


async def discover_shodan(session, target):
    """Query Shodan DNS domain info. Needs SHODAN_API_KEY."""
    subdomains = set()
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        print("  [Shodan] No API key (set SHODAN_API_KEY) — skipping")
        return subdomains
    url = f"https://api.shodan.io/dns/domain/{target}?key={key}"
    print("  [Shodan] Querying DNS domain info...")
    status, text = await _get_with_retry(session, url)
    if status == 200 and text:
        try:
            for prefix in json.loads(text).get("subdomains", []):
                name = _clean_sub(f"{prefix}.{target}", target)
                if name:
                    subdomains.add(name)
            print(f"  [Shodan] Found {len(subdomains)} subdomains")
        except (ValueError, TypeError):
            print("  [Shodan] Could not parse response")
    elif status in (401, 403):
        print("  [Shodan] API key rejected (401/403)")
    elif status:
        print(f"  [Shodan] Returned status {status}")
    else:
        print("  [Shodan] Request failed")
    return subdomains


# ── Optional CLI tools (skipped gracefully when not installed) ───────────────

async def discover_subfinder(target):
    """Run Subfinder CLI tool for subdomain discovery. Skips gracefully if not installed."""
    subdomains = set()
    if not shutil.which("subfinder"):
        print("  [Subfinder] Not installed — skipping (install: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest)")
        return subdomains

    print("  [Subfinder] Running passive enumeration...")
    try:
        proc = await asyncio.create_subprocess_exec(
            "subfinder", "-d", target, "-silent", "-timeout", "30",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)

        if stdout:
            for line in stdout.decode("utf-8", errors="replace").strip().split("\n"):
                name = _clean_sub(line, target)
                if name:
                    subdomains.add(name)

        print(f"  [Subfinder] Found {len(subdomains)} subdomains")
    except asyncio.TimeoutError:
        print("  [Subfinder] Timed out after 120s")
    except Exception as e:
        print(f"  [Subfinder] Failed: {e}")
    return subdomains


async def discover_amass(target):
    """Run Amass CLI tool for passive subdomain discovery. Skips gracefully if not installed."""
    subdomains = set()
    if not shutil.which("amass"):
        print("  [Amass] Not installed — skipping (install: go install github.com/owasp-amass/amass/v4/...@master)")
        return subdomains

    print("  [Amass] Running passive enumeration...")
    try:
        proc = await asyncio.create_subprocess_exec(
            "amass", "enum", "-passive", "-d", target, "-timeout", "2",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180)

        if stdout:
            for line in stdout.decode("utf-8", errors="replace").strip().split("\n"):
                name = _clean_sub(line, target)
                if name:
                    subdomains.add(name)

        print(f"  [Amass] Found {len(subdomains)} subdomains")
    except asyncio.TimeoutError:
        print("  [Amass] Timed out after 180s")
    except Exception as e:
        print(f"  [Amass] Failed: {e}")
    return subdomains


async def run_discovery(session, target):
    """Run all discovery sources in parallel and merge results."""
    print(f"\n{'='*60}")
    print("  PHASE 2: SUBDOMAIN DISCOVERY")
    print(f"{'='*60}")

    # 6 free APIs + 3 optional key-based APIs + 2 optional CLI tools.
    results = await asyncio.gather(
        discover_crtsh(session, target),
        discover_hackertarget(session, target),
        discover_alienvault(session, target),
        discover_urlscan(session, target),
        discover_rapiddns(session, target),
        discover_webarchive(session, target),
        discover_virustotal(session, target),
        discover_securitytrails(session, target),
        discover_shodan(session, target),
        discover_subfinder(target),
        discover_amass(target),
        return_exceptions=True,
    )

    all_subdomains = set()
    source_names = [
        "crt.sh", "HackerTarget", "AlienVault OTX", "URLScan.io",
        "RapidDNS", "WebArchive", "VirusTotal", "SecurityTrails", "Shodan",
        "Subfinder", "Amass",
    ]
    for i, result in enumerate(results):
        if isinstance(result, set):
            all_subdomains.update(result)
        elif isinstance(result, Exception):
            print(f"  [{source_names[i]}] Source failed with exception: {result}")

    # Always include the target domain itself
    all_subdomains.add(target)

    print(f"\n  ✓ Total unique subdomains: {len(all_subdomains)} (from {len(source_names)} sources)")
    return all_subdomains
