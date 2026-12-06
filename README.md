<p align="center">
  <img src="assets/logo.svg" width="140" alt="Blindspot logo" />
</p>

<h1 align="center">Blindspot</h1>

<p align="center">
  <i>Find what others miss.</i>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.12-blue" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/react-18-61dafb" alt="React 18" />
  <img src="https://img.shields.io/badge/AI-optional%20Ollama-black" alt="Optional Ollama AI review" />
  <img src="https://img.shields.io/badge/Local--first-analysis-green" alt="Local-first analysis" />
</p>

---

**Blindspot** is a local-first static-analysis tool for Android APKs. It combines a rule engine, optional MobSFScan analysis, and optional Ollama review, then exports HTML, PDF, or JSON reports. A finding is an evidence-backed lead to validate—not proof that an app is exploitable or secure.

Built by [@shuuubhraj](https://github.com/shuuubhraj).

## What changed in this hardening pass

This pass focused on reducing avoidable false positives, enforcing a configured safety bound, making tests reproducible, and removing misleading install/security claims. It does **not** certify overall detection accuracy; no client APK was used for validation.

| Earlier | Now |
|---|---|
| A configured third-party tool timeout was not actually enforced by the shared subprocess runner. | The runner now applies a monotonic deadline and stops the child process when the configured timeout expires. The existing return tuple and cancellation flow remain unchanged. |
| BS-X05 treated Stripe publishable (`pk_`) keys like secret credentials. | It reports only Stripe secret-key prefixes (`sk_live_`, `sk_test_`). Regression tests cover both a secret-key finding and a publishable-key clean control. |
| Clean-checkout API tests expected a generated APK fixture to already exist. | The integration test creates the synthetic fixture on demand. Its builder uses Python's standard `zipfile` module rather than requiring the external `unzip` executable. |
| The sample environment file contained storage paths from one developer's workstation. | Storage overrides are optional examples; portable defaults under `BLINDSPOT_DATA_DIR` are used unless an operator supplies paths. |
| Docker Compose exposed API and Ollama ports on every host interface by default. | Both ports bind to `127.0.0.1` by default. |
| Console and reports implied AI always ran on-device, third-party tools were sandboxed, every evidence item had source lines, and retention was automatic. | Console, reports, and docs now describe configurable Ollama endpoints, subprocess timeouts without OS sandboxing, artifact evidence where line numbers do not apply, and manual scan deletion. |

The console footer contains the same brief “earlier → now” summary. The logo, tagline, existing routes, scan workflows, and light/dark theme behavior are unchanged.

## What Blindspot checks

- **Rule-based analysis:** 200 registered rules across manifest, storage, network, cryptography, WebView, authentication, platform, secrets, and supply-chain checks.
- **Optional third-party analysis:** MobSFScan is integrated; JADX and apktool can improve decompiled-source coverage when installed.
- **Optional AI review:** Ollama can review selected code snippets. By default it connects to loopback, but snippets are sent to the endpoint configured in `BLINDSPOT_OLLAMA_URL`; use an endpoint you control.
- **Reports:** self-contained HTML, PDF, and versioned JSON exports.
- **Review workflow:** assessors can confirm, reject, accept risk, or mark a finding for review, with notes.

Severity (potential impact) and confidence (strength of evidence) are separate. A “PASS” means a specific check did not find a match; it does not mean the APK is secure. Missing optional tools reduce coverage and should be considered when interpreting results.

## Evidence and validation limits

- Treat results as leads. Confirm the cited artifact, code, configuration, and exploitability before reporting a vulnerability to a client.
- Source findings should show real file paths, line numbers, and excerpts. Manifest or binary metadata can be evidenced by artifact without source lines.
- AI output is advisory. Unverifiable suggestions remain hypotheses; a human must triage results.
- Third-party tools run as subprocesses with timeouts, **not** in an OS-level sandbox. They inherit the service account's permissions. For hostile APKs, use an unprivileged account or an appropriately constrained container.
- Completed scan data is not automatically purged in the current version. Delete completed scans explicitly; do not rely on `BLINDSPOT_RETENTION_DAYS` as an automatic cleanup policy.
- The automated suite uses a synthetic test APK. The assessment baseline was 542 passing tests; the post-change suite now passes **546 tests** (one upstream Starlette/httpx deprecation warning). No real client APKs, JADX, apktool, or Ollama review was part of the baseline assessment.

## Screenshots

<p align="center"><img src="screenshots/during%20scannig%20phase.jpg" width="800" alt="Live scan" /></p>
<p align="center"><b>Live scan</b> — pipeline progress and findings feed</p>

<p align="center"><img src="screenshots/Findings%20Screen.jpg" width="800" alt="Findings overview" /></p>
<p align="center"><b>Assessment overview</b> — severity summary and package metadata</p>

<p align="center"><img src="screenshots/Ai%20Findings%201.jpg" width="800" alt="AI findings" /></p>
<p align="center"><b>AI review</b> — advisory findings</p>

<p align="center"><img src="screenshots/Rule%20Library.jpg" width="800" alt="Rule library" /></p>
<p align="center"><b>Rule library</b> — searchable detection rules</p>

<p align="center">
  <a href="https://raw.githubusercontent.com/Shuuubhraj/blindspot/main/samples/blindspot-sample-report-diva.pdf">
    <img src="assets/sample-report-btn.svg" width="440" alt="View sample report" />
  </a>
</p>

## How it works

```text
Upload APK → Validate → Extract → Metadata → Decompile (optional tools)
    → MobSFScan → Custom rules → Ollama review (optional) → Report
```

The manifest is decoded by Blindspot's AXML parser; androguard provides optional enrichment. The pipeline continues when optional tools are missing and records coverage limitations. Static analysis does not execute the Android app or replace runtime testing, manual review, or a full mobile security assessment.

## Installation

### Requirements

- Python 3.12+
- Node.js 18+ only if rebuilding the web console (a prebuilt bundle is included)
- Java 17+ only for JADX/apktool decompilation
- Optional: [JADX](https://github.com/skylot/jadx), [apktool](https://apktool.org/), and [Ollama](https://ollama.com/)

### Windows (PowerShell)

```powershell
git clone https://github.com/Shuuubhraj/blindspot.git
cd blindspot\backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
blindspot serve
```

### Linux / macOS

```bash
git clone https://github.com/Shuuubhraj/blindspot.git
cd blindspot/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
blindspot serve
```

Open <http://127.0.0.1:8000>. The API is localhost-bound by default. For container use, `docker compose up --build` also publishes the API on `127.0.0.1:8000` only.

### Optional frontend build

```bash
cd frontend
npm ci
npm run build
```

## Usage

```bash
blindspot serve                          # API + web console
blindspot scan app.apk                   # scan from the terminal
blindspot scan app.apk --no-ai           # disable AI review
blindspot status <scan-id>               # check progress
blindspot findings <scan-id>             # list findings
blindspot report <scan-id> --format pdf  # export HTML / PDF / JSON
blindspot rules                          # list registered rules
blindspot system                         # tools and configured limits
```

To enable AI review, install Ollama, pull a compatible code model such as `qwen2.5-coder:7b`, then enable AI review for a scan. Model downloads are not performed automatically. If Ollama is unavailable, deterministic analysis continues without AI review.

## Configuration notes

Environment variables are optional. Common settings:

| Variable | Default | Purpose |
|---|---|---|
| `BLINDSPOT_DATA_DIR` | `backend/blindspot/data/` | Runtime database, uploads, and workspaces |
| `BLINDSPOT_HOST` | `127.0.0.1` | API bind address; do not expose publicly without authentication and deployment hardening |
| `BLINDSPOT_API_TOKEN` | empty | Optional API token for single-user localhost use |
| `BLINDSPOT_TOOL_TIMEOUT_S` | `600` | Maximum runtime for third-party tool commands |
| `BLINDSPOT_OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama endpoint; reviewed snippets are sent there |
| `BLINDSPOT_AI_MAX_FILES` | `12` | Maximum files sent for optional review |
| `BLINDSPOT_AI_TIMEOUT_S` | `300` | AI review timeout |

See [.env.example](.env.example), [security model](docs/SECURITY.md), and [troubleshooting](docs/TROUBLESHOOTING.md) for details.

## Project structure

```text
backend/blindspot/       FastAPI API, CLI, pipeline, rules, reports
backend/tests/           Unit and integration tests; synthetic fixture builder
frontend/                React + TypeScript + Tailwind console
scripts/                 Installation and documentation helpers
docs/                    Architecture, security, rules, model setup, troubleshooting
samples/                 Sample report exports
assets/                  Brand assets
```

## Author

Built by **[@shuuubhraj](https://github.com/shuuubhraj)** - *"Find what others miss."*
