# ThreatLens Progress

Claude updates this file at the end of every phase. The student can read it at any time or type `Status`.

## Phase status

| Phase | Name | Status | Date | Notes |
|---|---|---|---|---|
| 0 | Setup and App Shell | done | 2026-09-29 | pytest 8 passed; `npm run build` clean; GUI verified manually (Connected pill, demo job, refresh, cancel, sidebar, red pill on backend stop) |
| 1 | Dataset Hub | done | 2026-10-04 | Rebuilt after audit (Copilot version had fake imports). pytest 63 passed; `npm run build` clean; live API acceptance checks; student GUI test passed 2026-10-04 (Tuesday upload 445,909 rows, folder 3,119,345 rows, OpenPhish 300, Tranco 50,000, built dataset 600 rows, survives restart). |
| 2 | Cleaning Studio | done | 2026-10-05 | Hackathon scope. pytest 91 passed; `npm run build` clean; full CIC-IDS2017 cleaned via API (~2 min, train 1,536,509 / test 658,513 / hold-out 36, all leakage checks green, re-run identical); URL recipe on dataset #6 (0 domain overlap). Student GUI test passed 2026-10-05 (all 10 steps + Phase 1 tabs on #2). Dataset #2 `v1-clean` (version id 14) is the version Phase 3 uses. |
| 3 | Feature Engineering | done | 2026-10-06 | Hackathon scope. pytest 134 passed; `npm run build` clean. Network fs1 (feature set #1) on #2 v1-clean: 60 of 77 features, 60 s. PhiUSIIL #14 cleaned to v1-clean (version 17, hostname only, 27 s); URL fs1 (feature set #2): 12 features + OpenPhish extra test (183 hosts), 34 s. Student GUI test passed 2026-10-06 (all 8 steps + Datasets page). Determinism rebuild (fs2) matched fs1 exactly and was deleted. Phase 4 uses feature sets #1 (network) and #2 (URL). |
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

- Phase 3: network features = the 77 v1-clean feature columns minus 17 decided on TRAIN only: 8 constant, 4 near-constant (one value in >= 99.9 % of rows: Fwd URG Flags, CWE Flag Count 22 rows; RST Flag Count, ECE Flag Count 417 rows; all Benign), 5 exact copies (Subflow Fwd/Bwd Packets, Avg Fwd/Bwd Segment Size, Fwd PSH Flags). When copies tie, the Appendix E.3 name is kept (SYN Flag Count, not Fwd PSH Flags). 60 features, no scaling.
- Phase 3: Phase 4 models are RandomForest (main) + XGBoost (comparison): trees need no scaling, XGBoost is already in the fixed stack (LightGBM is not), class weights for the tiny PortScan/BruteForce classes.
- Phase 3: no live-compatible network set and no toggle (student decision: live PCAP is cut in hackathon mode). Future work: a 43-feature E.3 subset (E.3 minus RST Flag Count) for Phase 7 PCAP.
- Phase 3: PhiUSIIL (#14, UCI 967, CC BY 4.0) uses its own recipe `phiusiil-url-host`: reads ONLY `URL` and `label` (URLSimilarityIndex = 100 for every legitimate URL is a label leak), explicit label map 1 = legitimate / 0 = phishing (any other value fails the job), keeps the hostname only (scheme, one leading `www.`, path, query, port removed; international letters -> punycode), dedup and conflicts by host (58 conflicting hosts). Tranco not used for training.
- Phase 3: shortcut check on PhiUSIIL (saved in the cleaning report). Before: legitimate 100 % https / 100 % www / 0 % path / 0 % query / median 27; phishing 48.7 % / 41.4 % / 27.2 % / 6.0 % / 34. After (hostname only): all 0 % for both, median host length 15 vs 20. Best single signal afterwards: has a subdomain (0.74-0.76 balanced accuracy).
- Phase 3: URL split = domain groups split separately per class with a "fill" rule (a group that does not fit is skipped, filling continues). Plain group split gave 40.3 % vs 34.2 % phishing in train/test; now 38.5 % / 38.5 %. Phase 2's `group_split` is unchanged so older versions stay reproducible.
- Phase 3: URL features (hostname only, extractor `host-v1`): host_length, num_dots, num_hyphens, num_digits, digit_ratio, subdomain_count, has_ip_host, tld_risk, host_entropy, longest_label_length, suspicious_keyword_count, is_punycode (+ parse_error, dropped as constant on train). Only CONSTANT columns are dropped for URLs: rare flags like has_ip_host/is_punycode are deliberate phishing signs, not noise.
- Phase 3: tld_risk = smoothed phishing share per suffix (m = 10) fitted on train only; training rows get 5-fold out-of-fold values (folds by registered domain, crc32), test/extra test/scanner use the stored full-train table, unseen suffix -> prior (0.38).
- Phase 3: subdomain_count is kept (student decision); the limitation is recorded in the feature set; Phase 4 must train with and without it (`config.ablations.without_subdomain_count`).
- Phase 3: OpenPhish (#5) is the extra test set: 300 URLs -> 262 unique hosts -> 79 removed (registered domain in PhiUSIIL train) -> 183, phishing-only, so recall only.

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

- Phase 3: PhiUSIIL legitimate URLs are homepages of registered domains, so after stripping `www.` only 2.9 % have a subdomain vs 50.2 % of phishing (free hosting: web.app, firebaseapp.com, repl.co, weeblysite.com). Real legitimate subdomains (mail.google.com) may be flagged. Report as a limitation; Phase 4 measures the effect with/without subdomain_count.
- Phase 3: the OpenPhish extra test set has only 183 hosts and no legitimate URLs, so its recall is indicative only.
- Phase 3: suspicious_keyword_count also counts a brand inside the real registered domain (paypal.com scores 1); the model learns how much that matters from data.
- Phase 3: fixed a Phase 2 bug found by a new test: deleting a dataset that had a cleaned version failed (HTTP 500, foreign key v1-clean -> v0-raw). The versions are now unlinked before deletion.
- Phase 3: skipped in hackathon mode: MI ranking, correlation pruning (|r| > 0.98), histogram/heatmap explorer, live-compatible toggle, e-mail text features, WHOIS domain age. There is no "delete feature set" button.

## Experiment results (for the report)

<!-- Claude: after Phase 4 and later, record the best macro-F1 per task and where the full results live. -->
