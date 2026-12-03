# 🛡️ SIEM-Lite — Lightweight Linux SIEM & Threat Detection Dashboard

**Developed by Enna Bansal, Pratham Sahani, and Divyam Madaan**  
*Course: CSET-213 | School of Computer Science Engineering & Technology, Bennett University*

A lightweight, modular Security Information & Event Management (SIEM) platform built in Python. It ingests Linux authentication (`auth.log`) and UFW firewall (`firewall.log`) logs, normalizes events, applies time-window and rule-based threat detection mapped to the **MITRE ATT&CK** framework, persists incidents and user baselines in **SQLite**, correlates multi-stage attack chains, and visualizes alerts on an interactive **Flask + Chart.js** dashboard with on-demand **VirusTotal API v3** IP enrichment.

---

## 📸 Screenshots

### Main Threat Detection Dashboard
![SIEM-Lite Dashboard](siem-lite-main/screenshots/dashboard.png)

### VirusTotal IP Enrichment — Malicious vs. Clean
| Malicious IP Lookup | Clean IP Lookup |
| :---: | :---: |
| ![VT Malicious](siem-lite-main/screenshots/vt_malicious.png) | ![VT Clean](siem-lite-main/screenshots/vt_clean.png) |

---

## 🚀 Key Features

- **Log Ingestion & Normalization** (`src/parser/log_parser.py`) — Regex-based parsing of Linux `auth.log` (SSH failed/accepted logins, `sudo` execution) and UFW firewall logs into a unified Pandas schema.
- **5 MITRE ATT&CK Detection Rules** (`src/detector/detection_engine.py`):
  - **SSH Brute Force (`T1110` · HIGH):** `>= 5` failed SSH logins from the same IP within 5 minutes
  - **Port Scan (`T1046` · MEDIUM):** `>= 8` distinct blocked destination ports within 2 minutes
  - **Privilege Escalation (`T1548` · CRITICAL):** Suspicious `sudo` commands (`/bin/bash`, `/bin/sh`, `passwd`, `/etc/shadow`, `/etc/sudoers`)
  - **Credential Dumping (`T1003` · CRITICAL):** `sudo` access to `/etc/shadow`, `/etc/passwd`, or `/etc/gshadow`
  - **Off-Hours Login (`T1078` · MEDIUM):** Successful SSH logins outside business hours (`22:00–06:00`)
- **Multi-Stage Attack Chain Correlation** — Links sequential alerts from the same external IP within a rolling window (e.g., `PORT_SCAN` → `BRUTE_FORCE`) with a plain-English narrative.
- **SQLite Persistence, Baselines & Analyst Feedback** (`src/storage/db.py`) — Stores incidents in `siem.db`, tracks per-user login baselines (known IPs & typical hours), supports **True Positive / False Positive** feedback that dynamically adjusts source IP risk multipliers, and tracks response status (`OPEN`, `CONFIRMED`, `BLOCKED`, `FALSE_POSITIVE`).
- **Interactive Web Dashboard** (`templates/dashboard.html`) — Chart.js analytics, sortable alert columns, severity filters, live search, optional 15s auto-refresh, and one-click **VirusTotal v3** IP reputation lookup (`src/enrichment/vt_enrichment.py`).

---

## 🎯 Detection Rules & MITRE ATT&CK Mapping

| Rule | MITRE ID | Tactic | Severity |
| :--- | :--- | :--- | :--- |
| SSH Brute Force | `T1110` | Credential Access | 🔴 HIGH |
| Port Scan | `T1046` | Discovery | 🟡 MEDIUM |
| Privilege Escalation | `T1548` | Privilege Escalation | 🔴 CRITICAL |
| Credential Dumping | `T1003` | Credential Access | 🔴 CRITICAL |
| Off-Hours Login | `T1078` | Initial Access | 🟡 MEDIUM |

---

## 🛠️ Tech Stack

| Layer | Technology |
| :--- | :--- |
| Backend | Python 3.11+, Flask |
| Data Processing | Pandas |
| Database | SQLite (`sqlite3`) |
| Frontend | HTML, CSS, JavaScript, Chart.js |
| Threat Intelligence | VirusTotal API v3 |
| Framework & Config | MITRE ATT&CK, `python-dotenv` |

---

## ⚙️ Setup & Running Locally (Linux / WSL Ubuntu)

### 1. Clone the repository
```bash
git clone https://github.com/ennabansal07/Cyberproject.git
cd Cyberproject/siem-lite-main
```

### 2. Create a virtual environment & install dependencies
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Configure VirusTotal API key (optional)
```bash
cp .env.example .env
# Edit .env and add your VirusTotal API key:
# Get a free key at https://www.virustotal.com/gui/my-apikey
```

### 4. Run the dashboard
```bash
python app.py
```
Open **http://localhost:5000** in your browser.

---

## 🧪 Running Tests

The repository includes an 11-test functional & integration suite (`test.py`) covering log parsing, all five detection rules, attack-chain correlation, VirusTotal enrichment, SQLite feedback multipliers, user baselines, and Flask API endpoints:

```bash
python test.py
```

---

## 📁 Project Structure

```text
siem-lite-main/
├── app.py                        # Flask web app & REST API routes
├── test.py                       # Functional & integration test suite (11 tests)
├── requirements.txt              # Python dependencies
├── .env.example                  # Sample environment configuration
├── logs/samples/
│   ├── auth.log                  # Sample Linux auth log
│   └── firewall.log              # Sample UFW firewall log
├── screenshots/                  # Dashboard & VirusTotal UI screenshots
├── src/
│   ├── parser/log_parser.py      # Log ingestion & regex normalization
│   ├── detector/detection_engine.py  # 5 MITRE rules, risk scoring & correlation
│   ├── enrichment/vt_enrichment.py   # VirusTotal API v3 IP lookup
│   └── storage/db.py             # SQLite persistence, baselines & feedback
└── templates/
    └── dashboard.html            # Sortable & filterable SOC web dashboard
```

---

## 🔌 API Endpoints

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/` | `GET` | Renders the SIEM-Lite dashboard |
| `/api/alerts` | `GET` | Returns alerts, stats, attack chains, and user baselines as JSON |
| `/api/enrich/<ip>` | `GET` | On-demand VirusTotal v3 reputation lookup for an IP |
| `/api/alerts/<id>/feedback` | `POST` | Marks an alert `TRUE_POSITIVE` or `FALSE_POSITIVE` and updates IP risk multiplier |
| `/api/alerts/<id>/respond` | `POST` | Updates alert response status (`OPEN`, `ACKNOWLEDGED`, `BLOCKED`) |
