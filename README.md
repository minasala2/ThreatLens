# Threatifier

**Does linking phishing alerts to the same computer's later network activity detect compromised
machines better, or earlier, than either detector alone?**

Threatifier is a senior research project in Computer Engineering (Sulaymaniyah, Kurdistan Region,
Iraq). It combines a phishing detector and a network intrusion detector in one web application,
and correlates their alerts into incidents.

```mermaid
flowchart LR
    A[Visited hostname] --> B[Phishing scanner<br/>reputation lists + ML]
    C[Network traffic] --> D[Network detection<br/>live rules / ML on flow files]
    B --> E[Correlation<br/>same host, fading over time]
    D --> E
    E --> F[Incident on the dashboard]
```

## What works today

- **Phishing scanner:** checks links with reputation lists and an XGBoost model.
- **Network analyzer:** Random Forest on flow files (Benign, DoS/DDoS, BruteForce, PortScan).
- **Live mode:** rules detect port scans, brute force and SYN floods on real traffic.
- **Correlation:** a phishing alert followed by suspicious traffic from the same host becomes an
  incident. The link gets weaker as time passes.
- **Response:** flagged sites raise a notification. Sites can be blocked by the user, or
  automatically when the evidence is strong, and unblocked at any time.

## Results so far

| Test | Result |
|---|---|
| Network model (Random Forest), later unseen traffic, CIC-IDS2017 | macro-F1 **0.861** |
| Network model, PortScan class only | F1 **0.477** |
| Phishing URL model (XGBoost, active version) | macro-F1 **0.864** |
| Same URL model without two easy hosting domains | macro-F1 **0.795** |
| Lab test: real browser click, then an SSH brute-force attack | one HIGH incident, about 45 s after the attack began |

### Pilot experiment: phishing-only vs network-only vs correlation

15 lab runs (13 December 2026): 6 with a phishing click followed by an attack, and 9 without a
compromise.

| Approach | Compromises detected | False alarms | Median time from attack to detection |
|---|---|---|---|
| Phishing-only | 6 / 6 | 6 / 9 | alert came before the attack |
| Network-only | 6 / 6 | 3 / 9 | 24.4 s |
| **Correlation** | 6 / 6 | **2 / 9** | 24.4 s |

In this pilot, correlation raised the fewest false alarms but was **not faster** than network-only.
The difference from network-only is a single run, so this is an early sign, not proof. Raw numbers:
[experiment results](docs/results/experiment_results_2026-12-13.json).

**Known weaknesses.** A random train/test split gives the network model 0.995, but it detects only
63.5 % of attacks from a DoS tool it never saw, and 6.0 % of an attack class it never saw. See
[the generalization results](docs/results/generalization_results_2026-12-08.json). Background DNS
lookups can also create false links between alerts.

## Next steps

- Complete the planned 21 runs, then add more, with different delays between click and attack.
- Fine-tune small transformer models for phishing **email** detection and compare them with
  classical baselines.
- Reduce false links, and release the labelled lab dataset.

Build notes are in [PROGRESS.md](PROGRESS.md) and the specification is in
[docs/BUILD_PLAN.md](docs/BUILD_PLAN.md).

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

## Live mode

Network Analyzer -> **Live (rules only)**. Threatifier listens on one interface (scapy + Npcap)
and every 60 s runs rules for port scans (one source, SYNs to more than 50 ports in a minute),
brute force (more than 20 connections a minute to port 21 or 22) and SYN floods.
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

### DNS watch: automatic phishing detection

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
  your laptop in the last few hours can make its own incident too.

## Ethics

Live capture only on networks you own or are authorised to monitor. Attack traffic is only
generated in our own lab, between machines we control. Threatifier never attacks other systems.
Blocking affects only the computer it runs on.
