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

## Ethics

Live capture only on networks you own or are authorised to monitor. Attack traffic is only
generated inside an isolated VM lab. ThreatLens detects and alerts; it never blocks or attacks.
