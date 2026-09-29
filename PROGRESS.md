# ThreatLens Progress

Claude updates this file at the end of every phase. The student can read it at any time or type `Status`.

## Phase status

| Phase | Name | Status | Date | Notes |
|---|---|---|---|---|
| 0 | Setup and App Shell | done | 2026-09-29 | pytest 8 passed; `npm run build` clean; GUI verified manually (Connected pill, demo job, refresh, cancel, sidebar, red pill on backend stop) |
| 1 | Dataset Hub | not started | | |
| 2 | Cleaning Studio | not started | | |
| 3 | Feature Engineering | not started | | |
| 4 | Training Studio | not started | | |
| 5 | Model Registry | not started | | |
| 6 | Phishing Scanner | not started | | |
| 7 | Network Analyzer | not started | | |
| 8 | Dashboard, Alerts, Correlation | not started | | |
| 9 | Users, Security, Settings | not started | | |
| 10 | Reports and Evaluation | not started | | |
| 11 | Mobile App and Extension (optional) | not started | | |
| 12 | Packaging, Testing, Demo | not started | | |

Status values: `not started`, `in progress`, `done`, `done with known issues`, `skipped`.

## Decisions log

<!-- Claude: add one line per important decision, e.g. "Phase 2: chose temporal split per file because ..." -->
- Phase 0: venv and start.bat use `py -3.11` (not `python`) because Python 3.14 is also installed and the ML dependencies do not support it yet.

## Known issues

<!-- Claude: list open bugs or limitations with the phase they belong to. -->

## Experiment results (for the report)

<!-- Claude: after Phase 4 and later, record the best macro-F1 per task and where the full results live. -->
