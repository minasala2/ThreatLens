# ThreatLens Progress

Claude updates this file at the end of every phase. The student can read it at any time or type `Status`.

## Phase status

| Phase | Name | Status | Date | Notes |
|---|---|---|---|---|
| 0 | Setup and App Shell | done | 2026-09-29 | pytest 8 passed; `npm run build` clean; GUI verified manually (Connected pill, demo job, refresh, cancel, sidebar, red pill on backend stop) |
| 1 | Dataset Hub | done | 2026-10-04 | Rebuilt after audit (Copilot version had fake imports). pytest 63 passed; `npm run build` clean; live API acceptance checks; student GUI test passed 2026-10-04 (Tuesday upload 445,909 rows, folder 3,119,345 rows, OpenPhish 300, Tranco 50,000, built dataset 600 rows, survives restart). |
| 2 | Cleaning Studio | done | 2026-10-05 | Hackathon scope. pytest 91 passed; `npm run build` clean; full CIC-IDS2017 cleaned via API (~2 min, train 1,536,509 / test 658,513 / hold-out 36, all leakage checks green, re-run identical); URL recipe on dataset #6 (0 domain overlap). Student GUI test passed 2026-10-05 (all 10 steps + Phase 1 tabs on #2). Dataset #2 `v1-clean` (version id 14) is the version Phase 3 uses. |
| 3 | Feature Engineering | done | 2026-10-06 | Hackathon scope. pytest 134 passed; `npm run build` clean. Network fs1 (feature set #1) on #2 v1-clean: 60 of 77 features, 60 s. PhiUSIIL #14 cleaned to v1-clean (version 17, hostname only, 27 s); URL fs1 (feature set #2): 12 features + OpenPhish extra test (183 hosts), 34 s. Student GUI test passed 2026-10-06 (all 8 steps + Datasets page). Determinism rebuild (fs2) matched fs1 exactly and was deleted. Phase 4 uses feature sets #1 (network) and #2 (URL). |
| 4 | Training Studio | done | 2026-10-08 | Hackathon scope. pytest 154 passed; `npm run build` clean; real-data runs via the API (network 3 models 140 s, Isolation Forest, URL 6 runs 26 s, same-seed reproduction, cancel). Student GUI test passed 2026-10-08 (all 8 steps). Text task not built (email model paused). |
| 5 | Model Registry | done | 2026-10-08 | Hackathon scope. pytest 169 passed; `npm run build` clean. Live on a scratch copy of the DB: run #28 registered in 7.5 s (65,712 + 183 URL host features rebuilt identically, confusion matrix reproduced, validation macro-F1 0.792048 reproduced), run #20 in 2.1 s (658,513 test rows, confusion reproduced); activation smoke test 100 rows; API predictions on all BruteForce/PortScan test rows match the stored confusion rows; threshold save + server restart kept both active models. Student GUI test passed 2026-10-08 (all 8 steps): #28 active in phishing_url, #20 active in network_supervised, both still active after restart, URL threshold restored to 0.4643. |
| 6 | Phishing Scanner | done | 2026-10-08 | Hackathon scope. pytest 202 passed; `npm run build` clean. Live on a scratch copy of the DB + bundle: model #28, warm latency ~13 ms (cold first scan 609 ms = model load); all 183 unseen-domain OpenPhish hosts give 150 Phishing = recall 0.8197, identical to run #28's stored extra-test result; threshold 0.65 turned mail.google.com Phishing -> Suspicious and back. 6 of 12 well-known legitimate hosts flagged (see Known issues). Student GUI test passed 2026-10-08 (all 7 steps). |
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

- Phase 4: yesterday's slow run (RF fit 290 s, test scoring 17 min, XGBoost hung 2 h) was the laptop's power settings (Energy saver, "Best Power Efficiency", sleep after 3 min). After switching to Best Performance and sleep = Never, the same code took RF fit 20.8 s / test 1.2 s, XGBoost fit 17.9 s / test 1.3 s. No threading code was changed (student decision: fix threads only if still slow).
- Phase 4: validation is carved from TRAIN (15 %): network = the latest 15 % of each original label x source file group (time order); URL = whole registered-domain groups per class. The test split is read only after the model and threshold are frozen and scored once, in full.
- Phase 4: Benign cap 300,000 applies to fit rows only, stratified by source file (day); every attack row is kept; validation and test are never sampled.
- Phase 4: tld_risk is re-fitted on the fit rows only (out-of-fold), validation rows use that table, so validation labels never reach fit features.
- Phase 4: Isolation Forest (network only) trains on Benign fit rows only; alarm threshold = 99th percentile of validation Benign anomaly scores (adjustable 90-99.99 in the wizard). It answers Benign vs Attack, reports a detection rate per original class, and cannot be compared with 4-class runs (the compare view refuses).
- Phase 4: ROC-AUC (one-vs-rest) and thinned ROC/PR curves (<= 150 points per class) are stored for the test split only.
- Phase 4 (model choice): Phase 6 uses the URL XGBoost WITHOUT subdomain_count (run #28, test macro-F1 0.864; 0.795 without the web.app/firebaseapp.com groups, see Known issues): it loses only 0.003 vs with the feature and avoids the PhiUSIIL subdomain shortcut. The network model (Random Forest #20, 0.861, vs XGBoost #21, 0.833) is decided in Phase 7.
- Phase 4: hackathon cuts: SMOTE/undersampling (imbalanced-learn not installed), Quick search and Manual hyperparameters (Appendix D defaults only), text/e-mail task, DistilBERT Colab export, autoencoder, permutation importance (models' own importance used; none for Isolation Forest).

- Phase 5: final runs: network Random Forest #20 and XGBoost #21 (experiment 7), URL XGBoost without subdomain_count #28. #5/#6 (experiment 2) and #14/#15 (experiment 5) are earlier same-seed runs with identical test macro-F1. Registered for the hackathon: #28 (phishing_url) and #20 (network_supervised).
- Phase 5: registering COPIES the run bundle to `data/models/registry/run-<id>/` (no retraining) and must pass three checks or nothing is registered: the copy re-scores the full test split and reproduces the run's stored confusion matrix cell for cell; URL features rebuilt from every test/extra-test host with the bundle's tld table equal Phase 4's feature files; the rebuilt validation split gives the stored validation macro-F1 at the stored threshold. Phase 4 stored no per-row predictions, so this replaces "compare with stored predictions".
- Phase 5: tld_risk: the bundle stores TWO tables. Inference (scanner) and the test split use the FULL-TRAIN table of feature set #2 (prior 0.384558); validation and the threshold were chosen with the table fitted on the FIT rows only (Phase 4 re-fit), rebuilt from seed 42 and kept as `fit_only` for the threshold tuner only. Recorded in metadata.json and MODEL_CARD.md (student decision).
- Phase 5: activation re-scores 100 stratified smoke rows saved at registration (scores within 1e-6, labels with the CURRENT threshold) before switching; a failure keeps the old model active. One active model per slot is enforced by a partial unique index in SQLite, not only in Python.
- Phase 5: inference refuses any column list that is not exactly the stored feature list in order (message lists missing / extra / first misplaced column). Rows with Infinity/NaN are returned as "not scored" (Phase 2 dropped such rows, so the model never saw them); they are not imputed.
- Phase 5: threshold tuner (phishing_url only) reads only `val_curve.json` (validation, 23,000 hosts); the test macro-F1 shown stays the Phase 4 number measured at 0.4643. At recall >= 0.95 the validation FPR is 0.66 (threshold 0.163), so 0.4643 is the sensible default.
- Phase 5: hackathon cuts: ensemble, zip import/export, Colab import, batch predict, rollback button, model delete, version compare, drift monitoring. The 68 MB URL Random Forest is not registered. Slot `network_anomaly` exists (Isolation Forest registers and activates; tested on the scratch DB) but nothing is registered in it.

- Phase 6: the scanner reuses `normalise_host` (PhiUSIIL recipe), `inference.url_feature_frame` with the bundle's full-train tld table and the strict `predict_with`. Verdict bands: Safe < min(0.40, threshold) <= Suspicious < threshold <= Phishing, threshold read from the active model each scan.
- Phase 6 (student decision A): an Alert is created when the model says Phishing OR OpenPhish lists the host; the verdict stays the model's. `evidence.trigger` = "model", "intel" or "model+intel"; the disagreement banner stays. One alert per scan, enforced by a unique `scan_id` in the database.
- Phase 6 (student decision B): phishing alerts are at least "medium"; Appendix G bands (>= 0.9 critical, >= 0.75 high, >= 0.5 medium) apply above that, so a Phishing verdict never makes a "low" alert.
- Phase 6: `event_time` is stored as typed with no time-zone conversion (a "Z" suffix is dropped without shifting), default = server local now, allowed 2000-01-01 .. tomorrow, so CIC-IDS2017 replay times (2017) match the dataset's naive timestamps. `created_at` stays UTC. Alert table: source, alert_type, severity, score, title, explanation, host_ip, src_ip, dst_ip, event_time, evidence, scan_id, model_id, status, incident_id (plain int until Phase 8), index (host_ip, event_time).
- Phase 6: explanations = XGBoost's own `pred_contribs` (TreeSHAP in log-odds; bias + contributions reproduce predict_proba to 1e-5, tested). Sentences state the fact and the direction and add a "why phishers do this" hint only when the value is really notable (trees are not monotonic: a 6-letter word can still push the score up slightly).
- Phase 6: OpenPhish = hostname match against the newest ready OpenPhish dataset (#5, 300 URLs, downloaded 2026-10-03). Refresh = re-import on the Datasets page. GSB/PhishTank/URLhaus return not_configured.
- Phase 6: IP-literal URLs are scored, not rejected. Fixed `normalise_host` for a bare IPv6 ('2001:db8::1' was read as host '2001' when the extractor re-normalised it); no PhiUSIIL train/test host contains ':', so no Phase 3/4 feature changed (pytest 202 incl. registry reproduction tests).
- Phase 6: hackathon cuts: email scan, batch scan, feedback loop/export, shap library, live GSB/PhishTank/URLhaus/AbuseIPDB calls, intel cache, OpenPhish auto-refresh, configurable bands.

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

- Phase 4: PortScan F1 is low (RF 0.477, XGBoost 0.355) because of PRECISION, not recall: RF finds 88.6 % of the 555 test port scans, but 1,008 DoS/DDoS test flows are also called PortScan (precision 0.326). Phase 7's rule-based port-scan detector covers this.
- Phase 4: URL validation macro-F1 (~0.78-0.80) is lower than test (~0.85-0.87) for every algorithm. Checked 2026-10-08 (report, not fixed): NOT unseen TLDs (unseen-suffix rows: validation 0.35 % vs test 0.27 %). Cause: two free-hosting domain groups landed in test, web.app (5,527 hosts) and firebaseapp.com (5,418), together 16.7 % of test rows, all phishing, all caught (recall 1.000). Validation's largest group is godaddysites.com (731). Without those two groups test macro-F1 is 0.800 (#12) / 0.795 (#28), the same as validation. So the honest URL estimate is ~0.80; the 0.86-0.87 test score is inflated by easy free-hosting phishing. Report both numbers.
- Phase 4: URL Random Forest bundles are large (68-70 MB, fully grown trees on 130k rows) vs 0.7 MB for XGBoost. Matters for Phase 5/6 load time; max_depth / min_samples_leaf tuning is postponed.
- Phase 4: Isolation Forest is weak on per-flow features: at 0.4 % false alarms it flags 12.3 % of DoS/DDoS and 0 % of BruteForce and PortScan (these look like normal single flows).
- Phase 4: experiment #1 (2026-10-07, under power saving) stays in the list as failed (XGBoost interrupted by a restart).

- Phase 6: 6 of 12 well-known legitimate hosts are flagged Phishing: mail.google.com 0.593, drive.google.com 0.668, docs.microsoft.com 0.769, accounts.google.com 0.960, login.microsoftonline.com 0.983, outlook.office365.com 0.985. Every flagged one has a subdomain; all hosts without one are Safe (google.com 0.245, github.com 0.245, paypal.com 0.163, amazon.co.uk 0.079, bbc.co.uk 0.013; en.wikipedia.org 0.259 is the only subdomain host that passes). Removing subdomain_count did not remove the PhiUSIIL homepage bias: num_dots carries the same signal (top reason for mail.google.com, +1.20 log-odds), and 'login'/'account' keywords add to it. Report as the main scanner limitation; a fix needs legitimate subdomain hosts in training (after the hackathon).
- Phase 6: IP-literal hosts score ~1.0 (185.23.4.10: 0.9999) because all 122 IP hosts in PhiUSIIL train are phishing; IPv6 (2001:db8::1: 0.998) was never seen in training (note shown in the GUI).
- Phase 6: OpenPhish on the 183 hosts whose domain is not in train: 150 Phishing, 7 Suspicious, 26 Safe (e.g. nhengenharia.com 0.21, roblox.com.bo 0.22, qr2.it 0.19). These show the disagreement banner and raise intel-only alerts. The 79 hosts whose domain is in train are all Phishing (seen in training, not evidence).
- Phase 6: the local OpenPhish copy is from 2026-10-03 and is never refreshed automatically.
- Phase 6 (for 6b): repeated scans of the same host + URL create duplicate alerts (student GUI test: 9 alerts for one host + URL). One alert per SCAN is enforced, but there is no de-duplication across scans; Phase 8 needs it (e.g. same host_ip + hostname within a window -> reuse the open alert) or the dashboard will be flooded.
- Phase 6 (for 6b): the Scan button can be clicked several times while a scan is running (student GUI test), so one click burst stores several scans and alerts.

## Friday polish (hackathon)

- Phase 4: the run page's "Flagged share per original class" chart shows no "0 %" label on zero-length bars (BruteForce, PortScan for Isolation Forest), so they look empty instead of zero.

## Experiment results (for the report)

<!-- Claude: after Phase 4 and later, record the best macro-F1 per task and where the full results live. -->
Phase 4, seed 42, test split, Appendix D defaults, class weights. Registered copies: #20 = #5, #21 = #6, #28 = #13 (same test macro-F1 to 6 decimals). Full metrics on the run pages (`/training/runs/<id>`), models in `backend/data/models/runs/<id>/`.

| Task | Run | Algorithm | Test macro-F1 | Notes |
|---|---|---|---|---|
| network (fs #1, Benign cap 300k) | #4 | Logistic Regression | 0.581 | PortScan F1 0.069, BruteForce 0.414; 65.7 s |
| network | #5 | **Random Forest** | **0.861** | Benign 0.998, DoS 0.981, BruteForce 0.988, PortScan 0.477; 25 s, 6 MB |
| network | #6 | XGBoost | 0.833 | PortScan 0.355; 26.7 s, 1 MB |
| network anomaly | #7 | Isolation Forest | 0.567 (Benign vs Attack) | 99th pct threshold; flags Benign 0.4 %, DoS 12.3 %, BruteForce 0 %, PortScan 0 % |
| URL (fs #2) | #12 | **XGBoost** | **0.867** | without subdomain_count (#13; student re-run #28): 0.864 (-0.003); OpenPhish recall 0.847. Without web.app/firebaseapp.com test rows: 0.800 (#12), 0.795 (#28) |
| URL | #8 | Logistic Regression | 0.866 | without (#9): 0.848 (-0.019) |
| URL | #10 | Random Forest | 0.848 | without (#11): 0.837 (-0.011); 68 MB |

Total network experiment (3 runs, 300k cap): 140 s. URL experiment (6 runs): 26 s. Re-running with the same seed reproduced every macro-F1 to 6 decimals (experiments #2/#3 vs #5; #2 vs #1 from the day before).
