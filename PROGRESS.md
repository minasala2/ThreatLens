# Threatifier Progress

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
| 6b | Scanner fix (reputation, dedup, reset) | done | 2026-10-08 | Hackathon fix; model #28 unchanged. pytest 210 passed; `npm run build` clean. 41 well-known legit hosts: model alone flags 33 Phishing + 1 Suspicious, final verdict 0 flagged. Headline cost: 608 of 25,282 URL test phishing hosts (2.40 %) cleared by the allowlist (593 the model had caught). Live (scratch DB): demo URL x3 -> one alert, hit 3; reset deletes scans + alerts only. Reset run once on the real DB (17 scans, 16 alerts deleted; models/datasets unchanged). Student GUI test passed 2026-10-08 (steps 1-5 + local-site check). URL threshold set to exactly 0.464309 (API, DB and metadata.json checked). |
| 7 | Network Analyzer | done | 2026-10-08 | Hackathon scope, Mode A (flow files) only. pytest 233 passed (23 new); `npm run build` clean. Live API on a scratch DB copy: test split (658,513 flows, 4.7 s) macro-F1 0.860674 = Phase 4's 0.861, 0 alerts saved, would make 25 (220 before the 5-flow ML minimum); scenario 19,490 flows, 1 alert. Student GUI test 2026-10-08: steps 1-7 passed with the expected numbers (test split 0.861 / would make 25 / 195 episodes below minimum; scenario 19,490 flows, peak 736 at 15:07, 1 alert created, 4 brute-force hits attached, 6 episodes below minimum). Step 8 (flow table filters, CSV export) only partly run, steps 9 (scenario CSV re-upload, reordered columns) and 10 (re-run extends the alert) NOT run in the GUI by the student; they are covered only by pytest and the scratch-DB API checks. |
| 8 | Dashboard, Alerts, Correlation | done | 2026-10-09 | Hackathon scope. Student GUI test passed 2026-10-09 (all 10 steps: live incident on the Dashboard, timeline, 0.890 high, status/notes survive re-run, alert drawer, offline dot). pytest 253 passed (20 new); `npm run build` clean. Scratch DB: demo pair in both orders -> 1 incident, high, 0.890189; window 10/30 no, 60/120 yes; false-link check 4 incidents (3 false). |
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
- Phase 1: option A for API keys: a minimal Settings page (API keys only) storing keys in the `app_settings` table; `backend/.env` (`THREATIFIER_PHISHTANK_APP_KEY`, `THREATIFIER_URLHAUS_AUTH_KEY`) is a fallback. Keys are never returned by the API and are redacted from errors and job logs.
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
- Phase 6b: MODEL UNCHANGED (#28). The well-known-domain allowlist is a hackathon decision (reputation layer after the model), not a model improvement. Order: OpenPhish listed -> "Phishing (OpenPhish listed)"; else registered domain in Tranco top 10,000 (dataset #4, downloaded 2026-10-03 21:12 UTC) and not a hosting platform and not an IP -> "Safe (well-known domain)"; else the model verdict. The model-alone verdict is always stored and shown ("Model alone: 98 % -> Phishing"). Alerts: OpenPhish listed, or model Phishing on a host that is not allowlisted.
- Phase 6b: registered domain for the allowlist uses the Public Suffix List WITH its private section (bundled tldextract snapshot, offline), so 'x.web.app' is its own registered domain and never matches Tranco. The model's features keep the plain PSL (training unchanged). `backend/config/hosting_platforms.txt` has three groups: (a) student list of 16 + 42 Tranco top-10k domains with >= 3 phishing hosts in PhiUSIIL TRAIN (google.com deliberately left out), (b) 8 platforms from the OpenPhish feed, (c) 17 providers found by looking at the URL TEST split, each with a comment.
- Phase 6b evidence. HEADLINE (groups a+b, before c): the allowlist clears 608 of 25,282 URL test phishing hosts (2.40 %), 593 of which the model had caught (recall cost ~2.3 points), mostly hosting/storage providers not in the PSL (windows.net 325, myhuaweicloud.com 100, mystrikingly.com 58, wpengine.com 23, myftpupload.com 20, binance.com 20, sibforms.com 12). Optimistic, tuned on test (a+b+c): 38 (0.15 %): binance.com 20 (api./ftp./kr./support.binance.com, probably PhiUSIIL label noise or real abuse; not checked), x.com, bing.com, forms.office.com, forms.monday.com, account.venmo.com, evernote.com, trezor.io, ipinfo.io and other singletons. OpenPhish unseen 183: 0 cleared, but group (b) came from that same feed (8 cleared before b), so it is not an independent check either. On PhiUSIIL legitimate test hosts the allowlist fixes only 62 of 3,497 model false positives (PhiUSIIL's legitimate sites are mostly not in the top 10,000): it helps famous sites, not the long tail.
- Phase 6b: alert dedup: same source + host_ip (missing matches missing) + hostname, event_time within 1 h of the alert's [first_seen, last_seen] -> the alert is updated (hit_count + 1, first/last_seen widened, event_time = first_seen, max score/severity, trigger merged, scan id appended to evidence.scan_ids); each scan keeps alert_id. New columns added at startup by `db.add_missing_columns()` (ALTER TABLE), so existing databases upgrade in place.
- Phase 6b: double submit: the Enter-key theory was not confirmed (HTML does not submit a form by Enter when its default button is disabled, and it was not reproduced in a browser). The page now sets an in-flight ref synchronously on the first submit and ignores any other submit (button, Enter, double-click) until the request settles.
- Phase 6b: demo reset: `POST /api/scan/reset` with {"confirm": "DELETE"} and a "Reset demo data" button with a typed confirmation; deletes alerts and scan_results only.
- Phase 6b: DEMO TIMESTAMP verified from data. The 36 hold-out Infiltration rows are all 192.168.10.8 -> 205.174.165.73:444. CSV text is day-first, 12-hour WITHOUT AM/PM, minutes only ('6/7/2017 2:19'); Phase 2's rule (hour < 8 -> +12 h) gives Thursday 2017-07-06 14:19 -> 15:45 (the afternoon file only contains raw hours 1-5, starting 13:00, so 02:19 is impossible). No flow between 192.168.10.8 and 205.174.165.73 exists before 14:19 in the Thursday afternoon file, none in the Thursday morning file. Demo phishing event_time = 2017-07-06 14:15:00. (Phase 6's GUI step used 2017-07-07 by mistake; those alerts were deleted by the reset.)
- Phase 6b: the phishing click at 14:15 is SIMULATED for the demo. In CIC-IDS2017 the infection of 192.168.10.8 was not via a phishing link (the dataset authors describe the infiltration as a malicious file, e.g. a Dropbox download, run on the victim). The network attack data (Infiltration flows, the victim's internal scan) is real.
- Phase 6: hackathon cuts: email scan, batch scan, feedback loop/export, shap library, live GSB/PhishTank/URLhaus/AbuseIPDB calls, intel cache, OpenPhish auto-refresh, configurable bands.

- Phase 7: network model = Random Forest #20 (active in network_supervised; test macro-F1 0.861 vs XGBoost #21 0.833). No anomaly model in the analyzer (Isolation Forest is weak on per-flow features and is not registered).
- Phase 7: inputs = (a) uploaded flow CSV (chunked upload; needs the 60 model features + Source/Destination IP and Port, Protocol, Timestamp; extra columns ignored; Timestamp ISO or CIC text via Phase 2's parser; optional `Label` mapped with the Phase 2 label map) or (b) server-side: the active model's v1-clean test split, or the demo scenario. Uploads accept ANY column order and extra columns: the analyzer selects the 60 features BY NAME in the stored order; only the internal call into `inference.predict_frame` is strict (a misordered frame passed to it directly is refused). Tested: a reversed-column CSV with an extra column gives identical predictions. Scoring uses `inference.predict_frame`, a vectorised sibling of `predict_with` with the SAME checks (exact feature list in order, Infinity/NaN = not scored); a test proves identical labels and scores (< 1e-9) on 200 rows incl. Infinity/NaN.
- Phase 7: per-flow results go to `data/analyses/<id>/flows.parquet` (server-paginated flow table, CSV export of flagged flows); only the summary is in the `network_analyses` table. The uploaded CSV copy is deleted after the job.
- Phase 7: evaluation runs do not create alerts: "Create alerts" defaults OFF for the test split, ON for the scenario and uploads. With it off, the summary still reports how many alerts it would have made.
- Phase 7: rules use FIXED one-minute windows (CIC timestamps have minute resolution, so the plan's 30 s window is impossible). port_scan: > 50 distinct destination ports from one source in one minute, ignoring reply-direction flows (source port < 1024 -> destination port >= 1024); without that filter the rule fired on 7 sources in the test split (servers answering clients' ephemeral ports). brute_force: > 20 flows to port 21/22 from one source in one minute. SYN-flood rule cut: flows have no per-packet SYN/SYN-ACK timing; ML DoS F1 is 0.981.
- Phase 7: HOME_NET (student decision, like Snort/Suricata): `home_net` setting, default 192.168.10.0/24 (THREATIFIER_HOME_NET in backend/.env). host_ip = src if src in HOME_NET, else dst if dst in HOME_NET, else src; evidence.host_role = "originator" (host_ip is the src) or "target" (host_ip is the dst). 172.16.0.1 (CIC firewall/NAT) is outside, so CIC attacks map to their victim as "target". Phase 8 will count only "originator" network alerts as signs of a compromised host.
- Phase 7: alert aggregation reuses the 6b de-duplication, now shared in `services/alerts.py` (scanner unchanged: 1 h window, same hostname). Network episodes: same key, chained with gaps <= 5 minutes (student decision: 60 s split one scan into 10 alerts). Keys: ML = source "ids-ml" + class + host_ip + src_ip; rules = source "ids-rule" + rule name (port_scan / brute_force) + src_ip, host = the most common HOME_NET host of its flows. An open alert within 5 minutes is extended (flow_count, first/last_seen, port counts, weighted mean confidence, hit_count). Every network alert stores evidence.analysis_ids.
- Phase 7: a brute_force hit overlapping (within 5 minutes) a port_scan of the SAME source is not its own alert; it is attached to the scan's evidence.during_scan ("repeated connections to port 21 during the scan (brute-force pattern)") with its counts (student decision).
- Phase 7: ML alert minimum (student decision): `ml_alert_min_flows` (backend config, THREATIFIER_ML_ALERT_MIN_FLOWS, default 5). An ML episode becomes an alert only with >= 5 flows; smaller episodes stay flagged in the flow table and are counted in the summary ("N ML episodes below the alert minimum"). Rule alerts have no minimum. "Confirmed by ML" on a rule alert needs an ML episode that meets the minimum. Cost on the test split (labelled): true attack flows that end up in no alert because of the minimum: DoS/DDoS 2 of 96,481 (0.002 %), BruteForce 0 of 2,746, PortScan 0 of 555; 303 of the 305 below-minimum flows are true Benign (false positives). The minimum stays at 5. Flows in no alert for other reasons are the model's misses (predicted Benign, no rule): DoS 2,294, BruteForce 14, PortScan 63.
- Phase 7: severity (Appendix G): ML = band of the mean confidence, DoS/DDoS at least high. Rule = band of the rule score (1 - threshold / peak), capped at medium, unless an overlapping ML alert of the same class from the same source confirms it (then at least the ML alert's severity).
- Phase 7: ALERT_SOURCES is now ("phishing", "ids-ml", "ids-anomaly", "ids-rule"); "ids" was renamed "ids-ml" (no network alerts existed yet). Demo reset (`POST /api/scan/reset`) also deletes network analyses and their result folders; the exported scenario files are kept.
- Phase 7 (demo scenario, verified): 192.168.10.8 as src or dst, 2017-07-06 14:00-16:00, from v1-clean train + test + holdout = 19,490 flows: train BENIGN 16,866 (87 %), test BENIGN 2,588, holdout Infiltration 36. Victim as source 16,811, as destination 2,679. Port-scan peak 736 ports in the minute 15:07; 28 minutes above 50 ports (15:07-15:44). The model says Benign for 19,484 flows, DoS/DDoS 5, PortScan 1: it was trained on these flows as BENIGN, so the RULE catches the scan. (Phase 2's raw numbers were larger, 75,899 victim-originated flows and 1,012 ports at 15:19, because v1-clean is deduplicated; the rule still fires clearly.) Files: `data/scenarios/infiltration-192.168.10.8.{parquet,csv,json}`.
- Phase 7 (scenario alerts, verified, with the 5-flow ML minimum): 1 alert: ids-rule port_scan, host 192.168.10.8 (originator), medium, score 0.93, 15:07-15:44, 9,940 flows, peak 736 ports at 15:07, 28 windows, with 4 brute-force hits folded in (42/40/37/39 flows to port 21/22 at 15:13, 15:23, 15:32, 15:41); NOT confirmed by ML (the only ML PortScan episode is 1 flow). The 6 ML-flagged flows (DoS/DDoS 5: four 192.168.10.8 -> 192.168.10.50:21 or .16:445, one 162.125.4.1:443 -> victim; PortScan 1: 192.168.10.8 -> 192.168.10.9:135) are six 1-flow episodes below the minimum: flagged in the table, no alert. Before the minimum: 7 alerts (5 DoS, 1 PortScan, 1 rule); before the 5-minute gap and the brute-force folding: ~20.
- Phase 7 (test split, evaluation mode): macro-F1 0.860674 (Phase 4: 0.861), Benign 0.998, DoS 0.981, BruteForce 0.988, PortScan 0.477; 98,564 flows flagged; 0 alerts saved; it would make 25 (ML DoS/DDoS 15, PortScan 4, BruteForce 2, rule port_scan 1, rule brute_force 3); before the 5-flow ML minimum it was 220 (DoS 190, PortScan 14, BruteForce 12, rules 4); 195 ML episodes (305 flows) are below the minimum. Rules on the test split: port_scan fires on ONE source, 192.168.10.8, one minute (15:44, 162 ports), 784 flows all labelled BENIGN (the infiltration scan, label noise). brute_force fires in 41 minutes, all from 172.16.0.1; flows FTP-Patator 1,779, SSH-Patator 953, PortScan 70, Benign 0.
- Phase 7: hackathon cuts: PCAP mode, Scapy/dpkt extractor, E.3 live-compatible features, drift/parity check, live capture, lab dataset builder, Lab Guide, SYN-flood rule, anomaly model in the analyzer. The PCAP / Live capture / Lab builder tabs are visible but disabled ("after the hackathon").

- Phase 8: correlation = R1 possible_compromise only, CHANGED from Appendix G: match on host_ip only; only network alerts with evidence.host_role == "originator" count (a host being attacked is not evidence it was phished); the network alert's first_seen must be strictly AFTER the phishing alert's first_seen and at most `corr_r1_window_minutes` (default 120, THREATIFIER_CORR_R1_WINDOW_MINUTES) after its last_seen (repeat clicks). Appendix G's 10 minutes would miss the demo: the scan starts 52 minutes after the click, and attackers usually wait before scanning. Severity high, critical if combined >= 0.9.
- Phase 8: combined score = 1 - prod(1 - score_i), cap 0.99 (Appendix G), BUT an ids-rule alert NOT confirmed by ML counts at most `corr_rule_only_score_cap` = 0.74 (student decision B): "rule-only alerts at most medium" should also hold for the score. Without the cap the port-scan rule's 0.932 alone (>= 0.9) made every incident critical, whatever the phishing score. ML alerts and ML-confirmed rule alerts count with their raw score. The incident stores the breakdown (raw -> used, note).
- Phase 8: window sensitivity, demo pair (click 14:15, scan 15:07-15:44, real scratch-DB alerts): 10 min no, 30 min no, 60 min yes, 120 min yes.
- Phase 8: idempotent incidents: key "R1:<host>:<phishing alert id>" (unique in the DB), links in `incident_alerts` (an alert may be in several incidents; `alerts.incident_id` is unused). Correlation runs after the alert is COMMITTED, on create and on extend, in both directions (phishing looks forward, network looks back), so creation order does not matter. If correlation raises, its changes roll back, the alert stays saved and the error is logged; "Re-run correlation" (POST /api/incidents/rebuild) rebuilds all links, keeps status/notes of incidents that still hold, removes the rest. Correlation never changes an incident's status or notes (it adds "alert #N linked" history lines).
- Phase 8: hackathon cuts: R2 attack_campaign (Phase 7 alert episodes already merge repeats of the same thing), R3 brute_force_escalation (flows do not show whether a login succeeded), R4 scan_then_attack (time; the `rule` column stays so it can be added), bulk alert actions, WebSocket (5 s polling is enough for a single-user demo and saves ~2 h), Telegram/SMTP, users/auth, the "Run demo" button, alerts-over-time chart, top hosts.
- Phase 8: DEMO URL = https://dropbox-share-files.com/s/invoice.zip (model #28: 0.5776 -> Phishing, medium alert; not in OpenPhish, not allowlisted). The host is INVENTED to match CIC-IDS2017's story (the infiltration victim downloaded a malicious file from Dropbox); the click is simulated (see Phase 6b). Demo outcome: medium phishing + medium port scan -> one possible_compromise incident, HIGH, combined 0.890189 (= 1 - 0.4224 x 0.26). Critical would need a URL score >= 0.616 (and < 0.75 to keep the phishing alert medium); not searched for (student decision).
- Phase 8: live updates = TanStack Query polling every 5 s with a "Live" dot (grey when the backend is offline). The "Simulated for the demo" label is shown on a phishing click whose event time is more than a day before it was scanned (a replayed click).
- Phase 8: "alerts in the last 24 h" on the Dashboard uses the DATA clock: 24 h before the latest alert's last_seen (the demo replays 2017).
- Phase 8 (Friday polish, student decision, same pattern as option B): an ML alert with fewer than `ml_small_alert_flows` flows (default 20, THREATIFIER_ML_SMALL_ALERT_FLOWS) is at most MEDIUM (the cap beats the DoS/DDoS "at least high" floor; it never raises a severity) and counts at most 0.74 in an incident's combined score, shown as "DoS/DDoS 0.9x -> counted as 0.74 (only N flows)". When an ML alert is extended, its severity is re-judged on the TOTAL flow count, so a small alert that grows to >= 20 flows is uncapped. On the test split this makes all 9 workstation DoS/DDoS alerts (.17/.19/.51, 5-12 flows) medium; the real attacks on 192.168.10.50 (119-48,756 flows) keep high/critical. The 20-flow limit was chosen from that one test split (the false alerts had <= 12 flows, the smallest real one 119), not tuned further.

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
- Phase 6b (post-hackathon fix, model NOT changed now): local-site check by the student: gov.krd 0.127 Safe, asiacell.com 0.257 Safe, fastlink.krd 0.323 Safe, rudaw.net 0.416 Suspicious, kurdistan24.net 0.429 Suspicious, univsul.edu.iq 0.467 Phishing, uod.ac 0.565 Phishing. num_dots counts the dots INSIDE the public suffix, so every .edu.iq / .gov.iq (and .co.uk etc.) host starts one dot "worse": univsul.edu.iq's top reason is num_dots = 2 (+0.58 log-odds). Fix: count dots in the registered part only (labels before the public suffix), bump the extractor version, rebuild feature set, retrain, re-register. uod.ac has a different cause: its top reason is tld_risk for '.ac' (+1.23 log-odds, a suffix with a high phishing share in PhiUSIIL train); short country/academic suffixes with few training rows can be unfairly risky.
- Phase 6b (limitation): hostname-only scanning cannot catch phishing hosted on trusted platforms: a Google Form on docs.google.com, a page on forms.office.com or sharepoint.com shows "Safe (well-known domain)" or is judged by host alone. Only OpenPhish (if it lists the host) catches those. google.com is NOT on the platform list even though it had 7 phishing hosts in PhiUSIIL train, because listing it would flag mail/drive/accounts.google.com again. The page shows this warning next to every allowlisted verdict.
- Phase 6b: the allowlist costs ~2.4 % of test phishing recall (headline above) and only fixes famous sites. Tranco is a popularity list, not a safety list.
- Phase 6b: dedup is a read-then-write in Python; a truly simultaneous burst could still create two alerts (not observed: 4 concurrent requests gave one alert). The page guard stops it from the GUI.
- Phase 6b: the active URL threshold had drifted to 0.46596 after Phase 6 testing; set back to exactly 0.464309 on 2026-10-08 (metadata.json `threshold_source` now says "tuned on validation" because it was saved through the tuner; `threshold_phase4` keeps 0.464309424161911).
- Phase 6 (fixed in 6b, dedup): repeated scans of the same host + URL create duplicate alerts (student GUI test: 9 alerts for one host + URL). One alert per SCAN is enforced, but there is no de-duplication across scans; Phase 8 needs it (e.g. same host_ip + hostname within a window -> reuse the open alert) or the dashboard will be flooded.
- Phase 6 (fixed in 6b, in-flight guard): the Scan button can be clicked several times while a scan is running (student GUI test), so one click burst stores several scans and alerts.

- Phase 7 (limitation): the port-scan rule does NOT catch CIC-IDS2017's own PortScan attack in the test split. After Phase 2's dedup only 555 PortScan test flows from 172.16.0.1 remain, spread over 11 minutes, at most 41 ports per minute (below 50). The ML model catches it (PortScan recall 0.886, precision 0.326). The rule catches the infiltration scan the model was taught is BENIGN. Rules and ML cover different cases; report both.
- Phase 7 (limitation): the reply-direction filter means a scanner that sends from a source port below 1024 (e.g. `nmap -g 53`) is ignored by the port-scan rule.
- Phase 7 (limitation): one-minute FIXED windows: with second-resolution files a scan split across a minute boundary counts as two halves (51 ports as 26 + 25 does not fire).
- Phase 7: re-running the same file with alerts on EXTENDS the same alerts (no duplicates), but flow_count adds up again (the scenario rule alert shows 9,940 flows after one run and 19,880 after two). Demo order: reset, then analyse the scenario once.
- Phase 7: the model flags 5 scenario flows as DoS/DDoS (4 from the victim to FTP/SMB servers, confidence 0.69-1.00, and one 162.125.4.1:443 -> victim flow, 0.57). They are labelled BENIGN, so they are model false positives on label-noise traffic, but they come from the compromised host during the attack. With the 5-flow minimum they raise no alert (each is a 1-flow episode).
- Phase 7: macro-F1 on the scenario (0.25) is not meaningful: only the Benign class has labels there (Infiltration is out of scope). The GUI says so.

- Phase 8 (false-link check, scratch DB): test split with alerts ON (25 network alerts), then ONE phishing alert (dropbox-share-files.com, 0.5776) placed 10 minutes before the FIRST originator network alert of every HOME_NET host that has one (4 hosts). Result: 4 incidents on 4 hosts. 3 are FALSE links (workstations, normal web traffic): 192.168.10.17 CRITICAL 0.923 (ML DoS/DDoS alert #3, 9 flows to 443/80, score 0.817), 192.168.10.51 CRITICAL 0.927 (DoS/DDoS, 5 flows to 80/443, 0.827), 192.168.10.19 HIGH 0.835 (DoS/DDoS, 5 flows to 443/80, 0.610). The 4th, 192.168.10.8 HIGH 0.870, is the real infiltration scan (port_scan rule, 784 flows at 15:44). Only the FIRST alert per host links: the other 6 of the 9 false ML DoS alerts are on later days, outside the 120-minute window. So a phishing click on a workstation turns its next small ML false positive into a high/critical incident; ML alerts count with their raw score. Fix after the hackathon together with the Friday-polish item "cap ML alerts with fewer than ~20 flows at medium" (and cap their counted score like rule-only alerts). AFTER THE FIX (2026-10-09, same check re-run): still 4 incidents (the links do not change), but none critical: 192.168.10.17 HIGH 0.890 (DoS 0.817, 9 flows, counted 0.74), 192.168.10.51 HIGH 0.890 (DoS 0.827, 5 flows, counted 0.74), 192.168.10.19 HIGH 0.835 (DoS 0.610, 5 flows, below the cap, unchanged), 192.168.10.8 HIGH 0.870 (unchanged). Demo incident unchanged: 0.890189 high. Remaining limitation: a phishing click plus ANY originator alert still makes a high incident (3 false high incidents out of 4); only the severity is lower.
- Phase 8: an incident is anchored on ONE phishing alert. Two different phishing alerts on the same host before the same scan give two incidents that share the scan alert.

## Friday polish (hackathon)

- Phase 7: scenario page: hide/collapse the macro-F1 card when the file has only one labelled class (0.250 looks like a failure on screen, even with the note).
- Phase 7: the timeline's left axis shows 0-1 when Benign is hidden and only a few flows are flagged (scenario: 6 ML flows), so it looks empty.
- Phase 7: ML alert severity should depend on flow count. Verified by the student from /api/alerts after a test-split run with alerts on (after a reset): ML DoS/DDoS alerts were ids 5-19 (15). ids 12-17 (6) were from 172.16.0.1 (real attacks); ids 5-11, 18, 19 (9) were from workstations 192.168.10.17/.19/.51 with 5-12 flows each to ports 80/443, severity high or critical, host_role originator. Proposal: cap ML alerts with fewer than ~20 flows at medium. **DONE 2026-10-09** (see decisions log, Phase 8 Friday polish).
- Phase 7: the port-scan rule alert lists the 4 folded brute-force hits as 4 separate "Also:" lines; summarise them in one line.
- Phase 4: the run page's "Flagged share per original class" chart shows no "0 %" label on zero-length bars (BruteForce, PortScan for Isolation Forest), so they look empty instead of zero.

## live-lite: live mode, rules only (2026-10-09, merged into main)

Status: **done.** Student GUI test passed 2026-10-09 (steps 1-8: Live tab, loopback warning, phishing scan host 192.168.0.160, Start, nmap ~999 SYNs/min, rule check, high incident on the Dashboard, Stop). Built on branch `live-lite` (78c76eb), fast-forwarded into main; on main: pytest 262 passed, `npm run build` clean.
- Scope: live capture, port-scan RULE only (no ML on live traffic: models need exact CICFlowMeter features). scapy 2.8 + Npcap, BPF SYN-only, listen-only (pytest checks no scapy send function is used).
- Spike 15:51: `nmap -sT -p 1-1000 192.168.0.160` -> 999 SYNs 192.168.0.160 -> 192.168.0.160, 999 distinct ports on `\Device\NPF_Loopback`; 0 from the scan on Wi-Fi. No admin needed (Npcap AdminOnly=0); `start-live-admin.bat` as fallback.
- Decisions: live HOME_NET stored in `app_settings` (key `live_home_net`), separate from the file HOME_NET; default = current IPs as /32, default-route IP first (not the VirtualBox 192.168.56.1). Packet times are LOCAL naive (same clock as the phishing scanner). Live alerts: evidence `live: true`, no analysis id. Rule check every 60 s + "Check rules now" + a final check on Stop.
- Checks: pytest 262 passed (4 new in tests/test_live.py); `npm run build` clean. Scratch DB on port 8001: phishing scan host 192.168.0.160 -> nmap -> check: 999 SYNs, 1 window, alert #4 created, incident "Possible compromise of 192.168.0.160: phishing click, then port_scan", high, 0.890189. Second nmap + automatic 60 s check: alert #4 extended, still 1 incident.
- Known limits: fixed 60 s windows (a slow scan under 51 ports/min is missed); `nmap -g 53` style low source ports are ignored (same as file mode); uvicorn --reload stops capture when code changes.

## live-dns: automatic phishing detection from DNS (2026-10-09, merged into main)

Status: **done.** Student GUI test passed 2026-10-09 (steps 1-10: Reset, org-trusted manual scan, Live start with DNS watch, univsul/rudaw not flagged, demo host flagged from DNS, nmap, exactly one high incident, false positive removes it, back to new restores it, Stop). Built on branch `live-dns` (5b5ce85, 47a7cf4), fast-forwarded into main; on main: pytest 273 passed, `npm run build` clean.

Goal: while live mode runs, score the hostnames this laptop looks up in DNS with the SAME scanner pipeline (no typing).

**False-positive spike, 17:27, 3 min of normal browsing (Google, YouTube, WhatsApp Web, BBC, Al Jazeera; Edge + Chrome):** 399 DNS queries, 136 names, all from 192.168.0.160; the demo name was seen (38 queries, A + HTTPS records; browsers on the default "automatic" secure-DNS setting, which stays plain DNS with this ISP's resolver). With the Phishing Scanner's own allowlist (Tranco top 10k, private-PSL registered domain) 111 names were allowlisted and 19 scored by the model: **16 of those 19 background names would have raised a phishing alert** (plus the demo), e.g. fonts.googleapis.com 0.95, safebrowsing.googleapis.com 0.99, xpaywalletcdn-prod.azureedge.net 0.999, dotcom.bbc-reporting-api.app 0.9997, cdn.speedcurve.com 0.80. The demo host scored LOWER (0.5776) than all of them, so no threshold separates them.

**Cause:** the URL model (PhiUSIIL) was trained on site HOMEPAGES; API, CDN and tracker hostnames that a browser resolves in the background were never seen in training (distribution shift). The allowlist missed them too: it uses the public suffix list WITH its private section, where googleapis.com, azureedge.net and fastly-edge.com are suffixes, so fonts.googleapis.com counted as its own unknown "domain".

**Fix (student decision A1): reputation layer first, model only on unknown hosts, for DNS mode only.** ICANN registered domain (googleapis.com = Tranco #6) checked against the FULL imported Tranco list (50k); hosting platforms (config/hosting_platforms.txt) are never trusted on popularity and in DNS mode are shown as "flagged, needs review (hosting platform)" without an alert; unknown hosts go through the unchanged scanner.scan_url (kind "dns"). Manual Phishing Scanner unchanged (its 10k list is a separate cache). Cost: phishing on a subdomain of a popular non-platform domain is missed in DNS mode.

**Re-check, 17:42, 5 min wider sample (Google, YouTube, WhatsApp Web, Facebook, Instagram, BBC, Rudaw, Kurdistan24, univsul.edu.iq + demo):** 507 queries, 184 names: 179 trusted, 1 skipped, 3 scanned, 1 needs review. **Would alert, excluding the demo: 1** (univsul.edu.iq 0.4672, just above the 0.4643 threshold); needs review: 1 (lh3.googleusercontent.com 0.9713); kurdistan24.net 0.4293 Suspicious (no alert); demo dropbox-share-files.com 0.5776 alert. The first sample with the new rule: 0 background alerts.

**Build (17:50-17:55):** `services/live_dns.py` (triage, DNS sniffer on the default-route interface, BPF `udp dst port 53`, queue + one worker thread, session cache), `scanner.score_host` split out of `scan_url` (same steps) + `scan_url(kind="dns")`, `/api/live/start` takes `watch_dns` + `dns_iface`, status has a `dns` block; Live panel: DNS checkbox + interface picker, privacy and secure-DNS notes, six count tiles, last 10 flagged, needs-review list; Phishing Scanner history shows a "live DNS" label. Checks: pytest 267 passed (4 new in tests/test_live_dns.py + the no-send check now also covers live_dns.py); `npm run build` clean.

**End-to-end on a scratch DB copy (port 8001), real Chrome/Edge DNS:** Start (DNS on Wi-Fi, 3 s incl. the 50k Tranco table) -> Chrome opens http://dropbox-share-files.com/login -> ~1 s later the panel lists dropbox-share-files.com 0.5776, alert created, host 192.168.0.160, local time, history row kind "dns" -> nmap -sT -p 1-1000 -> check: 1,004 SYNs, port_scan alert -> new incident "Possible compromise of 192.168.0.160: phishing click, then port_scan", high, 0.890189. Clean rehearsal after Reset with the automatic 60 s check: 2 incidents, because univsul.edu.iq (0.4672, a tab still open in Edge from the spike) also raised a phishing alert.

**Known issues (live-dns):**
- ~~univsul.edu.iq false alert~~ and ~~false positives keep incidents alive~~: fixed in round 2 below.
- `ipconfig /flushdns` needs an Administrator terminal on this laptop. Usually not needed: the session cache resets on Start and Chrome/Edge re-query after a few minutes.
- DNS mode misses phishing on subdomains of popular non-platform domains (wider allowlist, decision A1).
- lh3.googleusercontent.com (Google image host, a hosting platform) is model-flagged on every browse: listed as "needs review", no alert (by design).

**Round 2 (18:00-18:10), student decisions:**
1. **Organisation trusted list** `backend/config/org_trusted_domains.txt` (univsul.edu.iq, uod.ac, gov.krd, kurdistan24.net, rudaw.net, asiacell.com, fastlink.krd, korektel.com, qi.iq, fib.iq): used by BOTH the manual Phishing Scanner and DNS mode, checked after OpenPhish and before the popularity list and the model. A host equal to a listed domain or ending in ".<domain>" is "Safe (organisation trusted list)" (basis `org`), "Model alone: X" stays visible, no alert. **This is a customer-configurable allowlist, NOT a model fix.** The URL model over-scores real hosts with subdomains because it was trained on homepages; the real fix (count num_dots on the registered part only, then retrain) is post-hackathon work.
2. **False positives leave correlation:** alerts with status `false_positive` never link into an incident. Marking (or un-marking) an alert false positive re-runs correlation for its host (`correlation.recorrelate_host`): an incident that loses its phishing alert or its last network alert is removed; one that keeps both is updated (scores recomputed, auto-note "Alert #N marked false positive: alert(s) #N unlinked"). Rebuild ("Re-run correlation") respects it too. Other status changes still leave incidents alone.
3. **DNS mode: OpenPhish beats every allowlist** (as in the manual scanner): a hosting-platform host OR an org/Tranco-trusted host that the local OpenPhish copy lists goes through scan_url -> "Phishing (OpenPhish listed)" + alert.

Checks: pytest 273 passed (6 new: org list match + manual scan, FP removes incident / FP updates incident, DNS platform+OpenPhish alerts, org host not scored in DNS mode); `npm run build` clean. **Dry run, same rules as the live code, nothing stored:** fresh 5-min capture 18:01 (same 9 sites + demo; 386 queries, 129 names): 121 Tranco-trusted, 5 org-trusted, 1 skipped, 1 needs review (lh3.googleusercontent.com 0.9713), demo caught (0.5776), **0 alerts excluding the demo**. Same result on the 17:42 sample (184 names: 0, univsul.edu.iq now org-trusted) and the 17:27 sample (136 names: 0).

## sat-polish branch (2026-10-10, judging day; NOT merged until the student says so)

Branch `sat-polish` from main @ 6a943ac; one commit per item.
1. **New-incident notification** (c5b3e65): `IncidentNotifier` in the Layout reuses the 5 s Dashboard poll; an incident not seen before (key id + created_at, because "Reset demo data" restarts SQLite ids at 1) gives a red toast "New incident: Possible compromise of <host>", a two-tone beep (Web Audio, no file) and a desktop notification (click opens the incident). "Enable alerts" on the Dashboard asks permission once and unlocks the sound (browsers only allow both after a click; the sound unlock is lost on page reload). No backend change.
   **Emergency siren** (follow-up): high/critical incidents play a Web Audio sawtooth siren (600 -> 1400 -> 600 Hz, 1 s per cycle) and show a full-width red flashing banner "SECURITY INCIDENT: Possible compromise of <host>" until "Acknowledge" (stops the siren, opens the incident); the siren stops by itself after 15 s, the banner stays. Medium/low keep the beep; the toast stays for all. "Test alarm" (Dashboard, after Enable alerts; only shown with ?demo=1 in the URL) plays siren + banner for a fake incident, nothing saved.
2. **"What to do now"** (e8be591): template steps for possible_compromise on the incident page, filled from evidence (host, scan targets from dst_ips, clicked hostname); "Suggested steps. A human decides." No LLM.
3. **Slow port-scan rule** (cb3b619): > `slow_scan_min_ports` (100) distinct ports from one source in a SLIDING `slow_scan_window_minutes` (10) window, counted only on non-reply flows the one-minute rule did not catch; slow episodes next to a fast scan of the same source are folded. Alert type `port_scan`, evidence `rule.variant` "slow scan (10-min window)". Live mode keeps a 10-minute history of non-fast SYNs and a per-source "reported until" time, so each 60 s check only adds new flows. **Demo results unchanged** (scratch DB, before vs after): scenario 1 alert (port_scan 736 ports/min), test split would make 25 (macro-F1 0.860674); slow rule fired on 0 sources / 0 flows in both. Live, real nmap on loopback: `nmap -sT --scan-delay 1500ms -p 1-150 <IP>` (248 s, at most 42 SYNs per minute): fast rule silent, slow-scan alert created at the 3rd check ("107 ports in 10 minutes"), then extended twice; 1 alert.
4. **Hide unfinished** (60da2d5): Reports and Help moved to `HIDDEN_NAV_ITEMS` (no sidebar entry, no route); the "P9/P10/P12" sidebar badges and the disabled "PCAP" / "Lab builder" "(after the hackathon)" tabs removed; phase/hackathon wording replaced in the GUI and in request-time backend messages.

Checks: pytest 279 passed (6 new slow-scan tests: file mode 60 ports/10 min no, 120 ports/8 min yes, fast scan unchanged; live mode the same three); `npm run build` clean.

Known issues (sat-polish):
- The laptop IP changed overnight (now 10.157.164.74 on the new Wi-Fi); scanning an IP the laptop no longer has made nmap stall ("Host seems down", SynSent forever). Always copy the IP from the Live panel.
- Stored model cards (backend/data/models/registry/run-13, run-20, run-28/MODEL_CARD.md) still contain "Phase 4 threshold", "Phase 4 re-fit", "Phase 7's rule-based ...", "Phase 8 correlation scenario": written at registration; new or re-saved cards use the new wording.
- A slow-scan alert's title keeps the port count of its FIRST check (107), like every extended alert; the evidence peak grows.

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

Phase 7 Network Analyzer, model #20 on the full v1-clean test split (658,513 flows, 4.7 s incl. rules): macro-F1 0.860674, reproducing the run. Rules vs ML on the demo scenario: rule port_scan 28 minutes / 9,940 flows on 192.168.10.8, ML PortScan 1 flow.

Total network experiment (3 runs, 300k cap): 140 s. URL experiment (6 runs): 26 s. Re-running with the same seed reproduced every macro-F1 to 6 decimals (experiments #2/#3 vs #5; #2 vs #1 from the day before).

## Phase 14: Simple mode UI (branch simple-mode, 2026-12-03)

Status: **built, not yet verified on the laptop** (pytest and `npm run build` still to run there). Spec: docs/UI_SIMPLIFY_SPEC.md.
- Mode: `ui_mode` (simple | expert) saved in app_settings via `GET/PUT /api/settings/ui-mode`. Simple sidebar: Home, Check, Incidents, Settings.
- Home: protection panel with one Start/Stop button. `POST /api/protection/start` chooses the adapter (saved, else VirtualBox Host-Only, else the default-route adapter, never loopback), sets HOME_NET to that adapter's /24 plus the laptop's /32 IPs, then starts the existing capture. The website (DNS) watch is optional: if it fails, protection stays on and Home shows why.
- Check page: one text box; each link is scanned with the URL model. Pasted email text is not analysed yet (the page says so).
- Incidents: unchanged list; Dashboard simplified (status, numbers, incidents). Live radar and alerts-by-type chart moved out of Home.
- Settings: "Network adapter for protection" (save, reset to automatic). `GET/PUT/DELETE /api/settings/protection-adapter`.
- Live panel fix: while capture runs, the form shows the running adapter and HOME_NET instead of resetting to loopback.
- Tests: backend/tests/test_protection.py (adapter choice, HOME_NET derivation, UI mode and adapter saved values).

Decisions: the adapter choice is saved on Start, as the spec says, so the automatic choice is only used again after "Reset to automatic". Incidents Mark false alarm and Resolve are unchanged.

Known issues: Check does not analyse email; the Home page shows incidents from the existing feed (no separate "latest 5" limit); the Live panel fix was not tested in the browser yet.


## Blocklist (branch simple-mode, 2026-12-05)

Status: **built, not yet verified on the laptop** (run pytest and npm run build; then the GUI test below).
Supervisor decision 2026-12-05: real blocking + a Blocked view (CLAUDE.md safety rule updated).
- Table `blocked_items` (site | email). API: GET/POST /api/blocklist, DELETE /api/blocklist/{id},
  POST /api/blocklist/check-text.
- Websites: written to the OS hosts file between Threatifier markers (127.0.0.1 site, www.site); the rest of
  the file is never touched; ipconfig /flushdns after each change. Needs admin (start-live-admin.bat); without it
  the site is "Listed, not enforced" and the page says how to fix it.
- Attempt catcher: listener on 127.0.0.1:80/443 reads the Host header / TLS server name, raises a
  phishing-side alert `blocked_site` (dedup 10 min), shows a "Blocked by Threatifier" page on HTTP.
  The DNS watch also alerts when a blocked name is looked up (covers the not-enforced case).
- Emails: the Check page sends pasted text to check-text; a blocked address shows a red banner and raises
  `blocked_email`. Limitation: the app cannot see outgoing mail, so it cannot stop SENDING to a blocked address.
- Check page: "Block <site>" button on Suspicious/Phishing results. Blocked page in the Simple sidebar.
- Tests: tests/test_blocklist.py (temporary hosts file via conftest; never the real one; listener off in tests).
Known limitations: no wildcard subdomains in hosts files (site and www.site only); HTTPS shows a browser
connection error, not our page; browsers using their own secure DNS may skip the hosts file.
GUI test: start-live-admin.bat; Blocked: block example-blocked-test.com; open http://example-blocked-test.com
-> "Blocked by Threatifier" page; Blocked shows Attempts 1; Home/Alerts show "Attempt to reach blocked website";
Unblock -> the site's hosts lines disappear.

### Update 2026-12-05 (late): automatic blocking (A) + flagged popup (C)
- Bug fixed: the active URL model (run #28) was trained with extractor host-v1, but since 2026-12-03 the
  scanner fed it host-v2 num_dots (silently shifting its scores). Scanning now uses the extractor stored in
  the model's metadata (missing = host-v1); unknown versions are refused. New models trained after the
  feature-set rebuild use host-v2.
- Auto-block (services/blocklist.py, called at the end of scanner.scan_url): OpenPhish-listed, or model
  score >= the active model's 99%-precision point on validation (run #28: 0.939; validation: 46% of phishing
  auto-blocked, ~2.9 of 1,000 legitimate hosts wrongly blocked before trusted lists). Trusted-list hosts
  never; a site the person unblocked is remembered and never auto-blocked again.
- Popup (FlaggedPopup, every page): new phishing alert -> Block / Not a threat / Later; auto-block ->
  what and why + Unblock; blocked-item attempt -> notice. Blocked page shows an "Auto-blocked" tag.
- Tests added to tests/test_blocklist.py and tests/test_url_features.py.

### 2026-12-06: URL model decision (num_dots)
- Finding: extractor host-v2 (num_dots = dots before the public suffix) is an exact copy of subdomain_count, so
  the "without subdomain_count" ablation stopped removing the PhiUSIIL subdomain bias. Runs #41 (all) and #42
  (without subdomain_count) on feature set #3 (fs2, host-v2) were identical: test macro-F1 0.873, threshold 0.5432.
- Decision: keep run #28 (feature set #2, host-v1) as the active URL model. Its numbers: test macro-F1 0.864,
  honest score without web.app/firebaseapp.com 0.795, validation 0.792, OpenPhish recall 0.820.
  Runs #41/#42 are NOT registered; their higher score is likely the subdomain bias returning.
- Code: EXTRACTOR_VERSION back to host-v1 (default for new feature sets); host-v2 still readable. The
  .edu.iq false positives stay handled by the organisation trusted list.

### 2026-12-06: supervisor items 1 (real click) and 2 (no fixed window)
- One host, several addresses: protection/live start save the laptop's own IPs (app_settings
  `local_host_ips`); correlation treats any of them as the same host (Wi-Fi IP from the website watch,
  VirtualBox 192.168.56.1 from the scan). Other hosts unchanged. Needed for a REAL browser click to link.
- Fading correlation (default `corr_mode="fading"`): the phishing alert's counted score is multiplied by
  0.5^(gap / corr_half_life_minutes) (60), gap = network start - click; links while the weight >= 0.1
  (about 199 min). `corr_mode="fixed"` keeps the old 120-min window for comparison in the experiment.
  Effect on the demos: CIC pair (gap 52 min) 0.890 -> about 0.822 (still high); live lab (gap ~1 min) about 0.887.
- Tests: old correlation tests run in fixed mode (autouse fixture); new tests for fading and one-host linking.
- To do in the lab: unblock dropbox-share-files.com (Blocked page) before real-click runs.
- Decision A (2026-12-06): blocked attempts (alert types blocked_site / blocked_email) no longer start or join an R1
  incident (`is_phishing` excludes them); they still raise their own alert. Found when incident #4 linked a blocked visit
  of dropbox-share-files.com to a scan 53 minutes later. Finding: v0.dev (legitimate) was auto-blocked at 12:04 (score
  0.997, main reason: '.dev' ending is 99% phishing in PhiUSIIL); unblocked by the student and remembered.
- Remembered laptop IPs (2026-12-06, student approved): `local_host_ips` now stores {ip: last seen} and keeps every IP
  seen in the last `corr_local_ip_days` (7) days, instead of only the current ones. Found when the laptop moved from
  192.168.0.212 (morning) to 10.217.3.74 (night): the morning click no longer linked to the morning scan (incident #5
  vanished on re-run). 7 days, not forever, because DHCP can later give an old IP to another device (false same-host).
  Old list format still loads. The morning IP was already overwritten before this fix, so #5 returns only if that IP is
  seen again within 7 days.
- Browser policy layer (2026-12-07, student request: "block in normal windows too"): `services/browser_policy.py`
  writes the blocked sites into HKLM Edge + Chrome `URLBlocklist` policy as well as the hosts file. Reason: the hosts
  file only stops NEW lookups; a normal browser window with an open connection/own DNS cache kept reaching google.com
  for minutes, while InPrivate was blocked at once. The browser checks the policy on every page load. Keeps entries
  someone else put there; remembers ours in app_settings `browser_policy_owned`. Admin only; off in tests and non-Windows.
  Side effect: Edge shows "Your browser is managed by your organization" while a site is blocked.
- Gap 1, desktop notifications (2026-12-07, student approved): `services/notify.py` shows a Windows toast (PowerShell +
  built-in notification API, no new package; text passed via env vars, not pasted into the script) for: a visit to a
  blocked site (DNS watch), a flagged site from the DNS watch (wording says if it was auto-blocked), and a NEW live R1
  incident (not on "Re-run correlation"). Same event muted for `notify_repeat_minutes` (10). Click opens the dashboard
  page (`notify_open_url`, default http://localhost:5173). Off in tests and non-Windows; `notify_desktop=False` turns it off.
- Gap 2 (warn BEFORE a new, unknown site loads = Threatifier as the laptop's DNS resolver) NOT built: left for the
  supervisor to decide; report as limitation/future work. Today the DNS watch listens in parallel, so known-blocked sites
  are stopped before, new sites are warned during/after and auto-blocked from the next visit.

### 2026-12-07: live brute-force and DoS detection (network track, student approved "1+2")
- Before: live mode detected only PortScan; BruteForce and DoS/DDoS existed only for flow files (ML). Now all three
  scope classes are detected on real traffic (rules, capped at medium until ML confirms, like port_scan).
- brute_force (live): the existing Phase 7 rule (> 20 connections/min from one source to port 21/22) now runs in
  live_capture.check_rows; brute force during a scan by the same source is folded into the scan alert.
- syn_flood (new, live only): > 1,000 SYNs/min to ONE destination on <= 10 ports, all sources together; one alert per
  victim (DoS = 1 source, DDoS = many; spoofed --rand-source stays ONE alert). Extends by victim, not source. Flood
  packets are not kept in the slow-scan memory. The port limit keeps big port scans out (nmap -p- = scan, not flood).
- Offline CIC analysis unchanged (no new rule there), so Phase 7 numbers stay valid.
- New live network alerts raise a desktop notification (notify.network_attack).
- Rule check on simulated tool traffic (pandas only): ssh-brute 240/min, hydra 55/min -> brute_force; 3 SSH logins ->
  nothing; nping 2000/s and hping3 --rand-source -> syn_flood; nmap 1-1000 and -p- -> port_scan only; busy browsing
  and 900 conns/min to one server -> nothing. Known limits: UDP/ICMP floods are not seen (SYN-only capture); a
  legitimate client making > 1,000 connections/min to one port would be flagged; brute force on RDP (3389) not covered.
- Tests: tests/test_live_attacks.py (11).
- Live test 15:44: nmap ssh-brute laptop -> Kali gave brute_force alert #31 (peak 2,106 conns/min to port 22, originator)
  AND syn_flood alert #32 for the same attack (sshd refused most connections, nmap retried). Fix: a one-source flood on
  login ports only, overlapping that source's brute-force episode, is attached to the brute-force alert
  (fold_floods_into_brute_force); a DDoS on port 22 stays a flood. #32 kept in the DB as the recorded false positive.
- Tests: tests/test_live_attacks.py (13).

### 2026-12-08: incident — google.com stuck blocked in Chrome after unblocking (student: "never let that happen again")
- What happened: google.com was unblocked in Threatifier, but Chrome kept showing "Your organization doesn't allow you
  to view this site". The URLBlocklist entry stayed in the registry. Cause: (1) the backend ran WITHOUT admin at least
  once, so registry changes failed silently (only a short toast); (2) browser_policy only removed entries it still
  remembered as its own, and google.com had dropped out of that record, so a later admin run left it alone. The exact
  moment it dropped out is not logged. Fixed by hand: admin `reg delete` of both URLBlocklist keys.
- Safeguards:
  1. `browser_policy_owned` now only GROWS and is saved BEFORE the registry is written: any entry the app ever wrote
     is removed as soon as it is no longer blocked, including leftovers from failed runs.
  2. The browser layer is synced even when the hosts file write fails (an unblock reaches the browser whenever possible).
  3. GET /api/blocklist reports `admin` and `stuck_in_browser` (our entries still in Chrome/Edge but not blocked):
     red banner on EVERY page (StuckBlockBanner) + red banners on the Blocked page, with a "Fix now" button
     (POST /api/blocklist/resync) when running as admin.
  4. `emergency-unblock.bat` (self-elevating) + tools/emergency-unblock.ps1: removes both URLBlocklist keys and the
     Threatifier hosts section without the app. A test checks its markers match the app's.

### 2026-12-08: live lab results, DoS and DDoS (all three scope classes now verified live)
- DDoS: `sudo hping3 -S -p 80 --flood --rand-source 192.168.56.1` from Kali (about 30 s, overlapping the DoS test).
  -> ONE alert #41 syn_flood "(DDoS)" against 192.168.56.1 (target role): 83,507 SYNs captured from 83,500 spoofed
  sources, peak 73,434 in one minute. 0 packets dropped by the buffer. No R1 incident (the laptop was attacked, not
  compromised): correct.
- DoS: `nping --tcp -p 80 --flags syn --rate 1000 -c 15000 192.168.56.101` from the laptop (admin PowerShell).
  nping: 15,000 sent, 15,000 RST replies. -> alert #42 syn_flood "(DoS)" against 192.168.56.101, 1 source, originator
  192.168.56.1, 2,425 SYNs captured. Finding: only ~16% of the DoS packets were captured because the DDoS flood ran at
  the same time and the Python capture (scapy callback per packet) could not keep up; still 2.4x the threshold.
  Limitation for the report: capture throughput, not the rule, is the bottleneck at high packet rates.
- Earlier (2026-12-07): brute force alert #33 (one alert after the flood-fold fix). Port scan: alerts #19, #22.

### 2026-12-08: generalization test of the network model (Chapter 4)
Script: backend/scripts/generalization_test.py (same settings as the app's RF: 200 trees, balanced weights, median
imputer fitted on train, Flow ID/IPs/ports/Timestamp dropped, dedup before split, 300k cap). Data: CIC-IDS2017 day
files, every attack row + 1 in 6 BENIGN rows. Run by Claude in its workspace (scikit-learn 1.9.1), not inside the app.
Results: docs/results/generalization_results_2026-12-08.json. Report DETECTION RATE and FALSE-ALARM RATE (independent
of the 1-in-6 Benign sample); macro-F1 of E1/E2 depends on that sample and is not a headline number.
| Test | Train | Test | Attack detection | Normal flagged |
|---|---|---|---|---|
| E0 random 70/30 split | all days | same days | 99.9 % (macro-F1 0.995) | 0.11 % |
| E1 unseen DoS tool, new day | Mon-Wed (Hulk, GoldenEye, slowloris, Slowhttptest) | Fri LOIC DDoS | 63.5 % | 0.09 % |
| E2 reverse | Mon+Tue + Fri LOIC DDoS | Wed 4 DoS tools | 0.05 % | 0.07 % |
| E3 unseen class | E1 model (no PortScan) | Fri PortScan | 6.0 % flagged as any attack | 0.19 % |
Reading: the per-flow model learns the flow pattern of the TOOLS it saw, not "DoS" in general; a random split hides this
(0.995). Supports rules + correlation (the live rules caught every lab attack) and the Sommer & Paxson / Arp et al.
critique. Still to do: a true cross-dataset test (train CIC-IDS2017, test CSE-CIC-IDS2018) needs a 2018 download.

### 2026-12-08: real-click test PASSED + false-link decision
- Supervisor item 1 done for real: Edge click on dropbox-share-files.com 14:02:04 (alert #44, Wi-Fi 172.20.10.12) ->
  nmap ssh-brute from the laptop 14:03:00 (alert #45, lab IP 192.168.56.1) -> incident #8 "phishing click, then
  brute_force", HIGH, 0.889, created 14:03:45 (about 45 s after the attack started). One-host aliasing worked.
- Found: incidents #5-#7 (7 Dec, critical) are FALSE LINKS: background DNS lookups flagged at 14:11 (grsddbxzxicjt.site,
  imovpznxkujbh.space, cdn.jetboost.io) were treated as clicks and linked to a lab brute force 93 min later
  (fading weight ~0.34); one attack -> three incidents.
- DECISION (student): A now, B later. Keep the current behaviour and MEASURE false links in the experiment (S2-S4) as
  the "before" result. Later fix B (count only deliberate visits, e.g. ignore names looked up in background bursts;
  one attack joins only the most recent click's incident) and re-run the experiment as the "after" result.
- Also found: an hping3 flood left running in Kali for ~1 h (13:12-14:12, ~4 million SYNs) stayed ONE alert (#43).
- Limitation: the DNS watch scans each name once per protection session, so a repeat visit to the same site raises no
  new alert until protection is restarted (by design, avoids duplicates).

### 2026-12-08: comparison experiment runner (Chapter 3.9.4)
- backend/scripts/experiment.py (stdlib only, uses the app's HTTP API): `start S1..S4 [--delay 1|5|15|30]`, `attack`,
  `end`, `status`, `score`. Every run starts with the demo reset (clears alerts/incidents so runs cannot link to each
  other) and a protection restart (fresh DNS-watch session); the database is backed up once to
  backend/data/experiment/backup-<time>/ before the first run. Snapshots per run: backend/data/experiment/runs/R##.json;
  results: backend/data/experiment/results.md + results.json (git-ignored folder; copy results.md to docs/results/).
- Scoring: phishing-only = any phishing alert (not blocked attempt, not false positive); network-only = any originator
  network alert; correlation = any R1 incident. Time to detection from the typed `attack` moment to created_at.
- Attack in S1/S3 = nmap -sT -Pn -p 1-1000 192.168.56.101 from the laptop. S3 includes 5 min of normal browsing first
  (measures background-lookup false links, decision A). Plan: 3 runs per S1 delay + 3 each of S2-S4 = 21 runs.
- Tests: tests/test_experiment_score.py (3, scoring logic).

### 2026-12-13: Windows notification with buttons (student request: "make this show everywhere")
- A flagged site now raises a Windows toast with Block / Not a threat / Later, the same choices as the in-app popup,
  and it stays on screen until chosen (scenario "reminder"). Buttons open one-time links
  http://127.0.0.1:8000/api/notify/act/<token> (random, single use, 24 h): Block -> blocklist.add (added_from popup);
  Not a threat -> alert false_positive + re-correlation (same as the Alerts page). A confirmation page opens in the
  default browser. Auto-blocked sites keep the plain "blocked for you" toast.
- The toast XML is built and escaped in Python and passed to PowerShell in one env var. PowerShell errors go to
  data/logs/notify.log (the plain toasts were not appearing on 8 Dec; the log shows why next time).
- POST /api/notify/test shows a test toast with a working test button.
- Tests: tests/test_notify_buttons.py (6); test_notify.py title updated ("Suspicious site flagged").
