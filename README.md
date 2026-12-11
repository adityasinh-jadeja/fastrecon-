![CI](https://github.com/adityasinh-jadeja/fastrecon-/actions/workflows/ci.yml/badge.svg)

# FastRecon ⚡ v3.1

**An automated security reconnaissance & vulnerability scanning framework for bug bounty hunters, penetration testers, and security researchers.**

Enter a domain → FastRecon discovers subdomains (up to 11 sources: 6 keyless APIs, 3 optional key-based APIs, plus Subfinder & Amass), scans ports, finds hidden endpoints, tests for vulnerabilities (XSS, SQLi, CORS, etc.), analyzes security headers, hunts misconfigured cloud buckets (S3, GCP, Azure, Firebase), detects subdomain takeovers via CNAME + fingerprint matching, tracks new subdomains across scans with a SQLite diff engine, and generates professional reports (JSON, HTML, CSV) — all in one command.

---

## 🔑 Key Features

| Capability | Details |
|---|---|
| **Subdomain Enumeration** | Up to 11 parallel sources: crt.sh, HackerTarget, AlienVault, URLScan, RapidDNS, WebArchive (keyless) + optional VirusTotal, SecurityTrails, Shodan (API key) + Subfinder & Amass CLI tools, with retry/backoff on transient failures |
| **State Tracking** | SQLite-backed diff engine surfaces only NEW subdomains per scan cycle |
| **HTTP Probing** | HTTPS-first probing with status codes, page titles, server headers, and tech stack detection |
| **Cloud Asset Scanning** | Permutation-based checks against AWS S3, GCP Storage, Azure Blob, Firebase RTDB & Firebase Storage |
| **Subdomain Takeover Detection** | CNAME resolution + fingerprint matching against 20+ cloud services |
| **Vulnerability Scanning** | XSS, SQLi, CORS, Open Redirect, CRLF, Clickjacking, Host Header Injection, Directory Listing |
| **Security Headers** | A+ through F grading with individual header assessment |
| **Real-time Alerts** | Color-coded Discord & Slack webhooks with batched delivery |
| **Web Dashboard** | Built-in Flask UI with target management, scan triggering, result browsing, and data management |
| **Data Management** | Search, select, and bulk-delete subdomains; purge old scan data from the dashboard |
| **Structured Export** | Timestamped JSON, HTML, and CSV output for reporting and integration |
| **Port Scanning** | Async TCP scanner, top 20/100/1000 ports, banner grabbing, SSL cert extraction |
| **Tech Fingerprinting** | 30+ technologies: CMS, frameworks, servers, CDNs, WAFs, analytics |
| **Endpoint Discovery** | Path fuzzing (200+ paths), JS file parsing, API endpoint extraction |
| **Docker Support** | One-command containerized deployment with persistent data volumes |

---

## 📐 Architecture

```mermaid
graph TB
    A["🎯 Target Input"] --> B["ReconEngine v3.1"]
    B --> P1["Phase 1: DNS Recon"]
    B --> P2["Phase 2: Subdomain Discovery<br/>(up to 11 sources + Subfinder/Amass)"]
    B --> P3["Phase 3: Port Scanning"]
    B --> P4["Phase 4: Host Probing<br/>+ CNAME Takeover"]
    B --> P5["Phase 5: Tech Fingerprint"]
    B --> P6["Phase 6: Endpoint Discovery"]
    B --> P7["Phase 7: Vuln Scanner"]
    B --> P8["Phase 8: Header Analysis"]
    B --> P9["Phase 9: Cloud Hunting<br/>(S3/GCP/Azure/Firebase)"]
    B --> P10["Phase 10: Report Generation"]
    B --> DB["💾 SQLite State Tracking"]
    P1 --> R["Reporter: JSON + HTML + CSV"]
    P2 --> R
    P3 --> R
    P4 --> R
    P5 --> R
    P6 --> R
    P7 --> R
    P8 --> R
    P9 --> R
    P10 --> R
    R --> D["📊 Web Dashboard"]
    R --> W["🔔 Batched Webhooks"]
```

---

## 📦 Installation

### Option 1: Local (pip)

```bash
git clone https://github.com/adityasinh-jadeja/fastrecon-.git
cd fastrecon
pip install -r requirements.txt
```

### Option 2: Docker (Recommended)

```bash
docker-compose up --build
# Open http://localhost:5000
```

### Optional: Install Subfinder & Amass for Enhanced Discovery

FastRecon works without these tools (uses 6 built-in API sources), but they significantly increase subdomain coverage:

```bash
# Subfinder (recommended)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Amass (optional, slower but thorough)
go install github.com/owasp-amass/amass/v4/...@master
```

> **Note:** If Subfinder/Amass aren't installed, FastRecon gracefully skips them with a message — no crashes, no configuration needed.

### Optional: API Keys for Extra Subdomain Sources

FastRecon runs 6 keyless sources out of the box. Set any of these environment
variables to also query the matching provider (each is skipped gracefully when
its key is unset — no crashes, no configuration needed):

```bash
export VIRUSTOTAL_API_KEY=...       # VirusTotal v3 subdomains relationship
export SECURITYTRAILS_API_KEY=...   # SecurityTrails domain subdomains
export SHODAN_API_KEY=...           # Shodan DNS domain info
```

> Keys are read from the environment only — they are never written to disk,
> logged, or included in reports. All HTTP sources retry transient failures
> (HTTP 429/5xx/timeouts) with `Retry-After`-aware, jittered backoff.

---

## 🚀 Usage

### Web UI (Recommended)

```bash
# Start the web interface
python main.py --web

# Open http://localhost:5000 in your browser
# Use tabs: Scan | Targets | History | Subdomains
```

**Dashboard features:**
- **Scan tab**: Enter a domain, select mode, watch real-time progress
- **Targets tab**: Save domains for recurring scans, one-click re-scan
- **History tab**: View all past scans, export CSV/JSON, delete/purge old data
- **Subdomains tab**: Search subdomain database, select & bulk-delete entries

### CLI — Basic Scan

```bash
python main.py -t example.com
```

### CLI — Full Options

```bash
# Quick passive recon (no active vulnerability testing)
python main.py -t example.com --mode light

# Balanced scan with HTML report
python main.py -t example.com --mode normal --report html

# Deep aggressive scan with all report formats
python main.py -t example.com --mode aggressive --report all

# Generate CSV export
python main.py -t example.com --report csv

# Skip specific phases
python main.py -t example.com --skip-ports --skip-vulns

# With webhook alerts
python main.py -t example.com \
  --discord-webhook https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN
```

### All CLI Flags

| Flag | Default | Description |
|---|---|---|
| `-t, --target` | *required* | Target domain (e.g., `example.com`) |
| `--mode` | `normal` | Scan mode: `light`, `normal`, `aggressive` |
| `--report` | `json` | Report format: `json`, `html`, `csv`, `both`, `all` |
| `-o, --output` | `recon_results.json` | Output report file |
| `-c, --concurrency` | `50` | Max concurrent requests |
| `--skip-ports` | — | Skip port scanning |
| `--skip-vulns` | — | Skip vulnerability scanning |
| `--skip-endpoints` | — | Skip endpoint discovery |
| `--no-cloud` | — | Skip cloud storage hunting |
| `--discord-webhook` | — | Discord webhook URL |
| `--slack-webhook` | — | Slack webhook URL |
| `--wordlist` | — | Custom bucket suffix wordlist |
| `--web` | — | Launch Flask web UI |
| `--host` | `0.0.0.0` | Web UI host |
| `--port` | `5000` | Web UI port |
| `-v, --version` | — | Show version |

### Scan Modes

| Mode | Ports | Endpoints | Vuln Tests | Speed |
|---|---|---|---|---|
| **Light** | Top 20 | ~60 paths | No active tests | ⚡ Fast |
| **Normal** | Top 100 | ~150 paths | Basic injection tests | 🔍 Balanced |
| **Aggressive** | Top 1000 | ~300+ paths | Full payload set | 💥 Thorough |

---

## 💾 State Tracking

FastRecon uses a SQLite database (`data/fastrecon.db`) to track state across scan cycles:

- **Subdomain Diff Engine**: Compares each scan's subdomains against previously stored ones. Only NEW subdomains are highlighted — ideal for monitoring programs over time.
- **Scan History**: All scans are persisted with full reports, queryable from the dashboard or API.
- **Target Management**: Save targets for recurring scans with notes and last-scanned timestamps.

```bash
# First scan — all subdomains are "new"
python main.py -t example.com
# ✓ Total unique subdomains: 45 (from 8 sources)
# 🆕 New subdomains this scan: 45

# Second scan — only shows what changed
python main.py -t example.com
# ✓ Total unique subdomains: 48 (from 8 sources)
# 🆕 New subdomains this scan: 3
#   + new1.example.com
#   + new2.example.com
#   + staging.example.com
```

---

## 📊 Export Formats

| Format | Contents | CLI Flag |
|---|---|---|
| **JSON** | Full structured scan data | `--report json` |
| **HTML** | Visual report with severity grading, dark theme | `--report html` |
| **CSV** | Three files: alerts, subdomains, endpoints | `--report csv` |
| **Both** | JSON + HTML | `--report both` |
| **All** | JSON + HTML + CSV | `--report all` |

CSV files are timestamped: `example_com_20260721_120000_alerts.csv`

---

## 🐳 Docker

```bash
# Build and run with Docker Compose
docker-compose up --build

# Or build manually
docker build -t fastrecon .
docker run -p 5000:5000 -v $(pwd)/reports:/app/reports -v $(pwd)/data:/app/data fastrecon

# Run a CLI scan inside Docker
docker run -v $(pwd)/reports:/app/reports fastrecon python main.py -t example.com --mode normal

# Docker includes Subfinder for enhanced subdomain discovery
```

**Volumes:**
- `./reports:/app/reports` — Persists JSON/HTML/CSV reports
- `./data:/app/data` — Persists SQLite database (state tracking, scan history)

---

## 📁 Project Structure

```
fastrecon/
├── fastrecon/
│   ├── __init__.py              # Package init, version (3.1.0)
│   ├── config.py                # Signatures, wordlists, payloads, ports
│   ├── engine.py                # 10-phase pipeline orchestrator
│   ├── db.py                    # SQLite state tracking & diff engine
│   ├── dns_recon.py             # DNS enumeration & zone transfer
│   ├── discovery.py             # Subdomain discovery (up to 11 sources + Subfinder/Amass)
│   ├── port_scanner.py          # Async TCP port scanner
│   ├── prober.py                # Live host probing
│   ├── fingerprint.py           # Technology & WAF detection
│   ├── endpoint_discovery.py    # Path fuzzing & JS parsing
│   ├── vuln_scanner.py          # Vulnerability checks (11 tests)
│   ├── header_analyzer.py       # Security header grading
│   ├── takeover.py              # Subdomain takeover (HTML + CNAME)
│   ├── cloud_hunter.py          # Cloud bucket scanning (S3/GCP/Azure/Firebase)
│   ├── webhooks.py              # Discord & Slack batched alerts
│   ├── reporter.py              # JSON + HTML + CSV reports
│   ├── web_ui.py                # Flask web interface + data management APIs
│   └── templates/
│       ├── index.html           # Web UI: dashboard with tabs
│       └── results.html         # Web UI: results view
├── data/                        # SQLite database (auto-created)
├── reports/                     # Generated reports (auto-created)
├── main.py                      # CLI entry point
├── requirements.txt             # Python dependencies
├── Dockerfile                   # Container image (includes Subfinder)
├── docker-compose.yml           # Docker Compose config
├── .dockerignore                # Docker build exclusions
├── .gitignore                   # Git exclusions
├── LICENSE                      # MIT License
└── README.md                    # This file
```

---

## 🔌 API Endpoints (Web UI)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scan` | Start a new scan |
| `GET` | `/api/progress` | SSE stream for scan progress |
| `GET` | `/api/results/<id>` | Get scan results (JSON) |
| `GET` | `/api/report/<id>` | Get HTML report |
| `GET` | `/api/history` | List scan history |
| `GET` | `/api/stats` | Aggregate statistics |
| `GET` | `/api/targets` | List saved targets |
| `POST` | `/api/targets` | Add a target |
| `DELETE` | `/api/targets/<id>` | Delete a target |
| `GET` | `/api/subdomains/<target>` | List subdomains (with search) |
| `DELETE` | `/api/subdomains` | Bulk delete subdomains |
| `DELETE` | `/api/scans/<id>` | Delete a scan |
| `POST` | `/api/scans/purge` | Purge old scans |
| `GET` | `/api/export/<id>/csv` | Download CSV export |
| `GET` | `/api/export/<id>/json` | Download JSON export |

---

## ⚠️ Known Limitations

- **Single concurrent scan**: The web UI runs one scan at a time using an in-process thread. For multi-scan workloads, a proper job queue (Celery/RQ + Redis) would be needed.
- **No persistent auth sessions**: API key auth is stateless — every request must include the key. A session/JWT system would improve the UX for browser-based usage.
- **DNS resolution for SSRF blocking is point-in-time**: A target could pass validation and then have its DNS changed (DNS rebinding). Rate-limiting and post-resolution checks would mitigate this.
- **SQLite for single-user use**: Sufficient for a local tool, but would need PostgreSQL or similar for a multi-user hosted version.
- **No rate limiting on API endpoints**: Could be abused if exposed publicly. Consider adding Flask-Limiter for production deployments.

---

## ⚠️ Disclaimer

> **This tool is intended for authorized educational and ethical security testing only.**
>
> You must have explicit written permission from the owner of any target system before running FastRecon against it. Unauthorized scanning of systems you do not own or have permission to test is **illegal** and may violate local, state, and federal laws including the Computer Fraud and Abuse Act (CFAA).
>
> The authors assume no liability for misuse of this tool. Use responsibly.

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
