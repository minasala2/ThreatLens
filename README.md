# Threatifier: AI Cyber Threat Detection Platform

A web application for training and using machine-learning models that detect cyber threats:
a **Phishing Scanner** (legitimate / phishing) and a **Network Analyzer**
(Benign, DoS/DDoS, BruteForce, PortScan), with a security dashboard for alerts and incidents.

Final-year Computer Engineering project. Build progress is tracked in [PROGRESS.md](PROGRESS.md);
the full specification is in [docs/BUILD_PLAN.md](docs/BUILD_PLAN.md).

## Requirements

- Python **3.11** (on Windows it is started with `py -3.11`)
- Node.js **20** or newer
- Git

## Quick start

**Windows:** double-click `start.bat` (or run it from a terminal).

**macOS / Linux:**
```bash
chmod +x start.sh   # first time only
./start.sh
```

The script checks your Python and Node versions, installs everything on the first run, starts
the backend and the frontend, and opens **http://localhost:5173** in your browser.

- API documentation (Swagger): http://localhost:8000/docs
- To stop on Windows: close the "Threatifier backend" and "Threatifier frontend" windows.
- To stop on macOS/Linux: press Ctrl+C in the terminal.

## Project layout

```
backend/   FastAPI + SQLAlchemy + SQLite API (port 8000)
  app/       main.py, config.py, db.py, models/, schemas/, routers/, jobs/, services/, ml/
  tests/     pytest tests
  data/      database, uploads, datasets, models, logs (git-ignored)
frontend/  React + Vite + TypeScript + Tailwind single-page app (port 5173)
docs/      build plan
```

## Developer commands

```bash
# backend (from backend/, with the virtual environment active)
python -m uvicorn app.main:app --reload --port 8000
pytest -q

# frontend (from frontend/)
npm run dev
npm run build      # type-check + production build
```

## Live mode, rules only (live-lite branch)

Network Analyzer -> **Live (rules only)**. Threatifier listens on one interface (scapy + Npcap)
and every 60 s runs the port-scan rule (one source, SYNs to more than 50 ports in a minute).
Alerts go through the normal alert and correlation code. **No AI model runs on live traffic:**
the models need exact CICFlowMeter features a live extractor would not reproduce.

* **Safety:** live mode only listens; it never sends packets. Only scan your own machine, and
  only capture on networks you own or are allowed to monitor.
* **Windows:** a scan of your own IP goes through the **Npcap Loopback Adapter**, not Wi-Fi.
  Pick that interface for the demo (Npcap must be installed with loopback support).
* **HOME_NET** for live mode is set in the panel (default: your current IPs as /32). A new Wi-Fi
  gives a new IP: the panel warns when your IP is not in HOME_NET.
* **Admin:** usually not needed (Npcap "admin only" off). If the panel says it cannot open the
  interface, close the backend window, right-click `start-live-admin.bat` -> Run as
  administrator, then run `start.bat` as usual.
* **Demo:** phishing scan with host = your IP and time = now, then
  `nmap -sT -p 1-1000 <your IP>` (shown in the panel, ready to copy). The incident appears on
  the Dashboard within about a minute (or click "Check rules now").

### DNS watch: automatic phishing detection (live-dns branch)

With "Watch DNS for phishing" ticked, a second listener reads DNS **query names** on Wi-Fi.
Each new hostname goes through the Phishing Scanner (popular domains are skipped first, hosting
platforms are only listed for review), with host = your laptop and time = now. A phishing
verdict becomes a normal alert, so a later port scan of your laptop links into an incident.

* **Privacy:** only the hostname is used; no page content or full URL; nothing leaves the laptop.
* **Organisation trusted list:** `backend/config/org_trusted_domains.txt` (local universities,
  government, news, telecoms). Used by the Phishing Scanner and DNS mode, after OpenPhish and
  before the model: "Safe (organisation trusted list)". A configurable allowlist, not a model fix.
* **False positives:** marking an alert "False positive" on the Alerts page removes it from
  incidents (an incident without a phishing or a network alert disappears).
* **Secure DNS must be off** in the browser, or lookups are encrypted and invisible:
  Edge `edge://settings/privacy` -> Security -> "Use secure DNS" Off; Chrome
  `chrome://settings/security` -> "Use secure DNS" Off. Avoid Firefox for the demo.
* **Clean demo:** Phishing Scanner -> Reset demo data (deletes scans, alerts and incidents), close
  other browser tabs, Start live mode, open `http://dropbox-share-files.com/login`, check that the
  panel lists only that host as flagged, then run the nmap command. Any other phishing alert on
  your laptop in the last 2 hours makes its own incident too.

## Ethics

Live capture only on networks you own or are authorised to monitor. Attack traffic is only
generated inside an isolated VM lab. Threatifier detects and alerts; it never blocks or attacks.
