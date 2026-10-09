# ThreatLens: AI Cyber Threat Detection Platform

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
- To stop on Windows: close the "ThreatLens backend" and "ThreatLens frontend" windows.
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

Network Analyzer -> **Live (rules only)**. ThreatLens listens on one interface (scapy + Npcap)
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

## Ethics

Live capture only on networks you own or are authorised to monitor. Attack traffic is only
generated inside an isolated VM lab. ThreatLens detects and alerts; it never blocks or attacks.
