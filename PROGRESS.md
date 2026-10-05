# ThreatLens Progress

Claude updates this file at the end of every phase. The student can read it at any time or type `Status`.

## Phase status

| Phase | Name | Status | Date | Notes |
|---|---|---|---|---|
| 0 | Setup and App Shell | done | 2026-09-29 | pytest 8 passed; `npm run build` clean; GUI verified manually (Connected pill, demo job, refresh, cancel, sidebar, red pill on backend stop) |
| 1 | Dataset Hub | done | 2026-10-04 | Rebuilt after audit (Copilot version had fake imports). pytest 63 passed; `npm run build` clean; live API acceptance checks; student GUI test passed 2026-10-04 (Tuesday upload 445,909 rows, folder 3,119,345 rows, OpenPhish 300, Tranco 50,000, built dataset 600 rows, survives restart). |
| 2 | Cleaning Studio | done | 2026-10-05 | Hackathon scope. pytest 91 passed; `npm run build` clean; full CIC-IDS2017 cleaned via API (~2 min, train 1,536,509 / test 658,513 / hold-out 36, all leakage checks green, re-run identical); URL recipe on dataset #6 (0 domain overlap). Student GUI test passed 2026-10-05 (all 10 steps + Phase 1 tabs on #2). Dataset #2 `v1-clean` (version id 14) is the version Phase 3 uses. |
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
- Phase 1: CIC-IDS2017 was sourced from the Hugging Face mirror `bencorn/CICIDS2017` because the official UNB server was down; provenance keeps that note in the dataset metadata.
- Phase 1: the accepted CIC-IDS2017 copy is the `GeneratedLabelledFlows` folder, and the Windows folder name issue (`TrafficLabelling ` with a trailing space) was corrected to `TrafficLabelling` so the files remain readable.
- Phase 1: v0-raw keeps the original Timestamp text without parsing dates; Phase 2 will fix the mixed-format timestamp handling and timezone rules.
- Phase 1: `_source_file` is added on ingest so the later temporal split logic can group rows by source file while preserving the raw network identifiers.
- Phase 1 (audit, 2026-10-03): the earlier "done" report was wrong. The import job wrote 2 hard-coded rows labelled as imported; it was deleted and replaced by real downloaders. The earlier notes about the Hugging Face mirror and the folder rename could not be verified from the repo.
- Phase 1: ingest only strips spaces around column names and renames duplicates (`Fwd Header Length.1`); values are untouched (Timestamp text, raw labels, Infinity, empty rows). All cleaning is Phase 2.
- Phase 1: a folder becomes ONE dataset; all its files must have the same columns, otherwise ingest refuses (one feature schema per dataset).
- Phase 1: PhishTank's `online-valid.csv` downloads without a key (checked 2026-10-03), so the key is optional; if PhishTank refuses, the user gets the key instructions and the OpenPhish + Kaggle/Mendeley fallback. URLhaus requires a key.
- Phase 1: option A for API keys: a minimal Settings page (API keys only) storing keys in the `app_settings` table; `backend/.env` (`THREATLENS_PHISHTANK_APP_KEY`, `THREATLENS_URLHAUS_AUTH_KEY`) is a fallback. Keys are never returned by the API and are redacted from errors and job logs.
- Phase 1: memory: 100k-row chunks, pyarrow system memory pool, no parquet read-ahead. Full CIC-IDS2017 folder (8 files, 1.2 GB, 3,119,345 rows): ingest+profile 78 s, server peak ~575 MB (was ~3 GB before the fix).
- Phase 1: the profile reports duplicates twice: on all columns, and ignoring identifiers (Flow ID, IPs, ports, Timestamp). CIC Tuesday: 0.001% vs 12.6%. The second number is what a model sees.
- 2026-10-04: Hackathon mode until Saturday: phases 2–8 in reduced scope, phases 9, 11, 12 paused, email model paused (URL scanner provides the phishing signal). Full BUILD_PLAN resumes after the hackathon.
- Phase 1: requirements pins widened to `pandas>=2.2,<4` and `pyarrow>=17,<26` because the venv has pandas 3.0.6 / pyarrow 25.0.1 (Copilot's pins `<3`/`<20` did not match the installed versions).

- Phase 2: split is temporal per ORIGINAL label x source file, not per target class. Per target class put all FTP-Patator and all Wednesday DoS types only in train (checked on real data).
- Phase 2: CIC timestamps are day-first, 12-hour without AM/PM; hours 1-7 -> +12 h. Job fails if any time falls outside 08:00-18:00. All attack windows then match the published schedule.
- Phase 2: the 36 Infiltration rows are set aside before any row-removing step (never dropped, never trained on) -> `holdout_scenario.parquet` for Phase 8.
- Phase 2: dedup on feature columns only, before the split, keeping the earliest copy; conflicting duplicates (same features, different class) are all removed.
- Phase 2: identifiers (Flow ID, Source/Destination IP, Source/Destination Port, Timestamp) stay in the cleaned files but are not features; Destination Port excluded (shortcut risk). 77 features.
- Phase 2: 70/30 train/test, no validation split (Phase 4 can carve one from train). Sample cap postponed to Phase 4. Web Attack - Brute Force excluded.
- Phase 2: tldextract runs offline (`suffix_list_urls=()`, `cache_dir=None`); a test blocks sockets to prove it.
- Phase 2 (scenario check): victim 192.168.10.8 -> C2 205.174.165.73:444, 14:19-15:45. Between 14:00-16:00 the victim originated 75,899 flows to 781 IPs / 1,123 ports, max 1,012 ports in one minute (15:19); 75,863 labelled BENIGN, 36 Infiltration. All week the same host never exceeds 12 ports/minute, so a "many ports per source" rule fires only during the scenario.

## Known issues

<!-- Claude: list open bugs or limitations with the phase they belong to. -->
- Phase 1: Tranco URLs are home pages only (`https://domain/`) while phishing URLs usually have paths, so a URL model could learn "has a path = phishing". A warning is saved in the built dataset's provenance; report it as a limitation.
- Phase 1: OpenPhish gives only ~300 URLs per download, so PhishTank (~74,600 URLs) or other sources are needed before Phase 4. To reach 1:1 with PhishTank, Tranco top-N must be >= the phishing count; otherwise the builder uses all benign URLs and records the shortfall.
- Phase 1: CIC-IDS2017 v0-raw keeps 288,602 completely empty rows from the Thursday WebAttacks file (label shows as `<missing>`); Phase 2 must drop them.
- Phase 1: Infiltration has only 36 rows in CIC-IDS2017, so it is used as ground truth for the correlation experiment, not as a training class.
- Phase 1: uploads keep a copy of the uploaded file in `backend/data/uploads/` (deleted with the dataset). For very large datasets use "Local path", which keeps no CSV copy.
- Phase 1: URLhaus with a real key was not tested live (no key available); the parser is tested against the documented CSV format.
- Phase 1: the Settings sidebar item still shows the "P9" badge because only the API-keys part exists yet.

- Phase 2: PortScan shrinks from 158,930 to 1,850 rows: 76,265 rows are feature-identical to benign flows (dropped as conflicts) and the rest are repeats. Per-flow models will see few port-scan examples; Phase 7's rule-based detector covers it.
- Phase 2: CIC labels the infiltration victim's internal scan (75,863 flows) as BENIGN, so those flows sit in the Benign train/test data (dataset label noise; report it).
- Phase 2: benign test rows come from the same days as train (later in each day), not from unseen days. Report as a limitation.
- Phase 2: the URL group split is not stratified (dataset #6: phishing 234/66, legitimate 186/114).
- Phase 2: each cleaned CIC version is ~283 MB; there is no "delete version" button yet (deleting the dataset removes all versions). The determinism-check copy (v2-clean) of dataset #2 was deleted on 2026-10-05; only v1-clean remains.
- Phase 2: skipped in hackathon mode: recipe editor/step toggles, preview endpoint, e-mail recipe, version compare, rows-removed chart, constant-column and negative-value steps.

## Experiment results (for the report)

<!-- Claude: after Phase 4 and later, record the best macro-F1 per task and where the full results live. -->
