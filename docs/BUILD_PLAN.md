# Threatifier Build Plan (Phases 0-12)

This is the full specification for Threatifier. The student triggers each phase with `Phase N`.
Claude reads **only** the section for the current phase plus any Appendix it references.

- Phases are built in order. Each phase ends in a working, testable GUI.
- Every phase lists: Goal, Prerequisites, Backend, Frontend (GUI), Acceptance criteria,
  GUI test script, and What the student should understand.
- If an external API or library has changed since this plan was written, verify it against
  the official documentation, adapt, and record the change in `PROGRESS.md`.

## Phase map

| Phase | Name | Result the student can see |
|---|---|---|
| 0 | Setup and App Shell | App opens from one script; status light is green; demo job progress bar works |
| 1 | Dataset Hub | Upload/import datasets, preview rows, see class distribution |
| 2 | Cleaning Studio | Configure a cleaning recipe, run it, get a cleaned and split dataset version plus a report |
| 3 | Feature Engineering | Feature sets for network, URL and email tasks; feature explorer charts |
| 4 | Training Studio | Train several algorithms, watch progress, compare results |
| 5 | Model Registry | Save, activate, tune threshold, import/export models |
| 6 | Phishing Scanner | Scan URLs/emails with verdict, probability, reasons, threat-intel chips |
| 7 | Network Analyzer | Analyse flow CSVs and PCAPs (and optionally live traffic) for DDoS, brute force, port scans |
| 8 | Dashboard, Alerts, Correlation | Live dashboard, alert triage, correlated incidents |
| 9 | Users, Security, Settings | Login, roles, API key management, hardening |
| 10 | Reports and Evaluation | One-click DOCX/PDF experiment reports and benchmarks |
| 11 | Mobile App and Extension (optional) | Flutter app and Chrome extension using the same API |
| 12 | Packaging, Testing, Demo | Fresh-install test, end-to-end checklist, README, demo script |

---

## Phase 0: Setup and App Shell

**Goal:** a runnable project skeleton that starts with one script and proves the backend, the
database, the frontend and the background job system all work together.

**Prerequisites:** Python 3.11+, Node.js 20+, Git installed on the student's computer.

### Backend
- FastAPI app in `backend/app/main.py` with CORS allowing `http://localhost:5173`.
- `config.py` using pydantic-settings; reads `backend/.env` (create `.env.example`).
- `db.py`: SQLAlchemy engine for SQLite at `backend/data/threatifier.db`; create tables on startup.
- `GET /api/health` returns `{status, version, db, time}`.
- Job system (`app/jobs/`): `jobs` table (see Appendix A), a runner using a
  `ThreadPoolExecutor(max_workers=2)`, helpers `job.update(progress, message)` and `job.log(line)`.
  Jobs must survive a page refresh (state in DB). On startup, mark stale `running` jobs as `failed`.
- `POST /api/jobs/demo` starts a 20-second demo job that reports progress every second.
- `GET /api/jobs`, `GET /api/jobs/{id}`, `POST /api/jobs/{id}/cancel` (cooperative cancel flag).
- Logging to `backend/data/logs/threatifier.log` (rotating).
- `requirements.txt` with pinned major versions.

### Frontend (GUI)
- Vite + React + TypeScript + Tailwind + React Router + TanStack Query + Recharts.
- App layout (see Appendix F): left sidebar with all future pages. Pages not built yet show a
  friendly "Coming in Phase N" card.
- Top bar: app name, backend status pill (green "Connected" / red "Backend offline"), polling
  `/api/health` every 10 s.
- **System** page: health details and a "Run demo job" button with a live progress bar,
  log lines, and a cancel button.
- Shared API client in `src/api/client.ts` with typed functions and error toasts.

### Scripts and repo
- `start.bat` (Windows) and `start.sh` (macOS/Linux): check Python and Node versions, create
  the venv if missing, install requirements, run `npm install` if `node_modules` is missing,
  start backend and frontend, then open `http://localhost:5173` in the browser.
- `.gitignore` covering `backend/data/`, `.env`, `.venv/`, `node_modules/`, `dist/`, `*.joblib`,
  `*.parquet`, `*.pcap*`.
- Create `PROGRESS.md` from the template if it does not exist; `README.md` with quick start.
- Initialise git if the folder is not already a repository.

### Acceptance criteria
- Running the start script opens the app and the status pill is green.
- Stopping the backend turns the pill red within 10 s, with no crash in the UI.
- The demo job goes from 0 to 100 % in the GUI; refreshing the page mid-job keeps progress; cancel works.
- `pytest -q` passes (health test, job lifecycle test). `npm run build` passes with zero type errors.

### GUI test script
1. Run the start script. 2. Confirm the green "Connected" pill. 3. Open **System**, click
"Run demo job", watch it progress, refresh the page, confirm progress continues. 4. Start a
second demo job and cancel it. 5. Click through every sidebar item.

### What the student should understand
Client/server architecture and REST; why long tasks run as background jobs; what a virtual
environment and `requirements.txt` are for; how the frontend knows the backend is alive.

---

## Phase 1: Dataset Hub

**Goal:** get data into the system, from uploads, local paths or free online sources, and
understand it before cleaning.

**Prerequisites:** Phase 0.

### Backend
- Tables: `datasets`, `dataset_versions` (Appendix A). The raw import becomes version `v0-raw`.
- **Upload:** chunked upload endpoints (`POST /api/uploads/init`, `PUT /api/uploads/{id}/chunk`,
  `POST /api/uploads/{id}/complete`) with 10 MB chunks. Accept `.csv`, `.parquet`, `.zip`
  (containing CSVs or `.eml` files), `.eml`. Configurable max size (default 5 GB).
  Protect against zip-slip and zip bombs (limit total extracted size).
- **Register local path:** `POST /api/datasets/register-path` for a file or folder already on
  disk (huge datasets). Validate the path exists and is readable; never move the original.
- **Import from free sources** (Appendix C): `POST /api/datasets/import/{source}` running as a job:
  - `openphish`: community feed, labelled `phishing`.
  - `phishtank`: verified online phish dump; needs an app key in Settings. If missing, return
    a clear message explaining how to get one and the fallback.
  - `tranco`: top-N domains (default 50,000) converted to `https://<domain>/` URLs, labelled `legitimate`.
  - `urlhaus` (optional): recent malware URLs, labelled `malicious_other`. Needs a free
    abuse.ch Auth-Key. Clearly marked as **malware, not phishing**; excluded from phishing
    training by default.
  - Save provenance: source, URL, download time, row count, licence/usage note.
- **Build phishing URL dataset:** `POST /api/datasets/build-phishing-urls` combines chosen
  phishing sources with Tranco benign URLs at a chosen ratio (default 1:1), normalises URLs,
  deduplicates, and outputs columns `url, label, source, collected_at`.
- **Ingest job:** convert to parquet in chunks (`pd.read_csv(chunksize=...)`, dtype downcasting),
  keep a `_source_file` column (needed for temporal splitting later), detect the dataset type
  (`network_flow`, `phishing_url`, `phishing_text`) and suggest a preset (Appendix B).
- **Profile job:** rows, columns, size on disk, dtypes, missing %, infinity counts, approximate
  duplicate rate, label distribution, first 100 rows. Store as JSON.
- Endpoints: `GET /api/datasets`, `GET /api/datasets/{id}`, `GET /api/datasets/{id}/preview`,
  `GET /api/datasets/{id}/profile`, `PATCH /api/datasets/{id}` (name, type, label column, preset),
  `DELETE /api/datasets/{id}`.

### Frontend (GUI)
- **Datasets** page: table (name, type, rows, size, versions, status, created), "Add dataset"
  button opening a modal with three tabs: Upload (drag and drop with per-file progress),
  Local path, Import from source (cards for OpenPhish, PhishTank, Tranco, URLhaus with
  "needs key" badges), plus a "Build phishing URL dataset" wizard.
- **Dataset detail** page with tabs: Overview (profile cards), Preview (virtualised table),
  Columns (dtype, missing, unique, min/max, infinity count), Labels (bar chart of class
  counts with imbalance ratio), Provenance.
- After ingest, a confirmation panel: detected type, suggested preset, label column dropdown.

### Acceptance criteria
- A single CIC-IDS2017 day CSV (~200-300 MB) uploads with a progress bar and is profiled.
- Registering a folder of CSVs works without copying them.
- Import OpenPhish + Tranco, then build a phishing URL dataset; its label chart shows both classes.
- Missing API keys produce a helpful message, not a crash.
- Datasets persist after restarting the backend. Tests cover type detection and zip-slip protection.

### GUI test script
1. Add dataset, Upload, drop `Tuesday-WorkingHours.pcap_ISCX.csv` (or any CIC day file).
2. Confirm preset "CIC-IDS2017" and label column `Label`. 3. Open the Labels tab.
4. Import OpenPhish and Tranco (top 20,000). 5. Build a phishing URL dataset at 1:1.
6. Restart the app and confirm everything is still listed.

### What the student should understand
Why parquet instead of CSV; what class imbalance looks like and why it matters; why
provenance (where the data came from and when) belongs in the report.

---

## Phase 2: Cleaning Studio

**Goal:** turn a raw dataset into a clean, leakage-safe, split dataset version using a visible,
reproducible recipe.

**Prerequisites:** Phase 1.

### Cleaning recipe
A recipe is an ordered JSON list of steps. Presets (Appendix B) pre-fill it; the student can
toggle steps and edit parameters. **Cleaning may only remove or rename data. Imputation and
scaling happen later inside the training pipeline, fitted on the training split only.**

Network flow steps:
1. Normalise column names (strip, collapse spaces) and keep the rename map.
2. Drop duplicated columns (e.g. `Fwd Header Length.1` in CIC-IDS2017).
3. Fix label text (strip, fix broken encodings such as `Web Attack \x96 Brute Force`).
4. Remove repeated header rows (rows where `Label == "Label"`, seen in CSE-CIC-IDS2018).
5. Replace +/-infinity with NaN, then drop rows with NaN in feature columns.
6. Drop rows with negative values in columns that cannot be negative (preset list).
7. Drop constant columns.
8. Move identifier columns out of the feature set: Flow ID, Src IP, Dst IP, Src Port,
   Timestamp. Keep Timestamp as hidden `_time` for splitting only. `Destination Port` is
   dropped by default with a tooltip explaining the shortcut-learning risk (toggle available).
9. Label mapping to target classes (`Benign`, `DoS/DDoS`, `BruteForce`, `PortScan`) using an
   editable table: original label, row count, target class or "exclude". Keep the original
   label in `_orig_label` for reporting.
10. Deduplicate rows on features plus label; also remove **conflicting duplicates** (same
    features, different labels) and report how many.
11. Downcast float64 to float32.

Phishing URL steps: normalise (trim, lowercase scheme and host, drop fragment), validate
(scheme http/https, parseable host), drop invalid, deduplicate, remove URLs present in both
classes, add `_domain` (registered domain via `tldextract`) for group splitting.

Phishing text steps: parse `.eml` (subject, from, reply-to, body, links, attachment count),
strip HTML, normalise whitespace, drop empty or very short (<20 characters) messages,
deduplicate by content hash.

### Split step (part of every recipe)
- **Temporal per source file** (default when `_time` exists): within each `_source_file`,
  sort by time and split 70/15/15. Every class appears in every split and the test data
  is always later in time than the training data. Warn if any class is missing from a split.
- **Group by domain** (default for URLs): no registered domain appears in more than one split.
- **Stratified random** (fallback; default for email text): show a yellow banner explaining
  that random splits on flow data can overestimate performance.
- **Sample cap:** stratified sample to N rows (default 300,000) with a "keep all minority
  rows" option and a per-class cap. Sampling happens *after* splitting.
- Fixed random seed stored in the version.

### Backend
- `POST /api/cleaning/preview`: dry run on a 50,000-row sample, returns rows removed per step.
- `POST /api/cleaning/run`: job producing a new `DatasetVersion` with `train/val/test` parquet
  files and a cleaning report JSON (rows before/after each step, class counts per split,
  removed columns, conflicting duplicates, warnings).
- **Automatic leakage checks** after the split, shown as badges: identical feature rows across
  train/test (should be 0), domain overlap for URLs (should be 0), identifier columns present
  in features (should be none).
- Recipes: save, load, export/import as JSON (useful for the report appendix).

### Frontend (GUI)
- **Cleaning** page: pick a dataset version. Left: recipe steps as cards with toggles and
  parameters. Right: "Preview impact" results and the label-mapping table with live counts.
- "Run cleaning" shows job progress, then the report: a waterfall chart of rows removed per
  step, a per-split class distribution chart, leakage badges (green/red), and warnings.
- Version list with a compare view (rows, classes, columns between two versions).

### Acceptance criteria
- The CIC-IDS2017 preset produces a version with no NaN/infinity, only the 4 target classes
  (classes absent from the uploaded file are shown as "0 rows"), identifiers removed, and all
  leakage badges green.
- The URL recipe produces zero domain overlap between splits.
- Re-running the same recipe with the same seed gives identical row counts.
- Unit tests for each step and for the leakage checks.

### GUI test script
1. Cleaning, choose the CIC dataset, confirm preset. 2. Click "Preview impact".
3. In the label-mapping table, confirm FTP-Patator/SSH-Patator map to BruteForce.
4. Run cleaning and read the waterfall chart. 5. Confirm all leakage badges are green.
6. Repeat with the phishing URL dataset using "Group by domain".

### What the student should understand
What data leakage is and the three leakage checks; why imputation and scaling happen after
the split; why temporal and group splits are more honest than random splits.

---

## Phase 3: Feature Engineering

**Goal:** produce model-ready `FeatureSet`s for the three tasks and let the student explore features.

**Prerequisites:** Phase 2.

### Backend
- `feature_sets` table (Appendix A).
- **Network:** numeric features from the cleaned version. Options, all computed on the train
  split only: drop highly correlated features (|r| > 0.98), keep top-K by mutual information,
  and a **"Live-compatible features only"** toggle that restricts features to the contract in
  Appendix E.3 (required if the model will be used on PCAP/live traffic in Phase 7). The
  result lists excluded features and the reason for each.
- **Phishing URL:** `extract_url_features(url) -> dict` (Appendix E.1) run as a job over all
  splits. Optional WHOIS domain age (off by default; slow; cached; rate-limited). Invalid URLs
  never crash: they return defaults plus `parse_error=1`.
- **Phishing text:** store the TF-IDF configuration (n-grams, max_features, min_df); the vectoriser
  itself is fitted during training on train only. Add handcrafted features (Appendix E.2).
- Explorer endpoints: histogram per class for a feature, correlation matrix (top 30), MI ranking.

### Frontend (GUI)
- **Features** page: choose a cleaned version, choose the task, configure options, create a FeatureSet.
- **Feature Explorer:** feature picker with a per-class histogram, a correlation heatmap and an
  MI ranking bar chart. Plain-language descriptions of each URL feature.

### Acceptance criteria
- URL extractor has 10+ unit tests (normal, IP host, punycode, very long, malformed, no scheme).
- One FeatureSet is created for each task. The live-compatible network set shows the included and excluded features.
- Explorer charts render in under 3 s on a 300k-row version.

### GUI test script
1. Features, network task, enable "Live-compatible features only", create. 2. Open the
explorer and look at `SYN Flag Count` by class. 3. Create the URL FeatureSet and compare
`has_ip_host` between classes.

### What the student should understand
What each feature measures and why it could separate attacks from normal traffic; why
feature selection must use the training split only; what the live-compatible contract is for.

---

## Phase 4: Training Studio

**Goal:** train, evaluate and compare algorithms from the GUI.

**Prerequisites:** Phase 3.

### Backend
- Tables: `experiments`, `runs` (Appendix A). Each selected algorithm is one Run; runs execute
  sequentially as jobs with progress, logs and cooperative cancel.
- Algorithms per task: see Appendix D. Every model is an sklearn `Pipeline` (imputer + scaler
  where needed + model) so preprocessing is saved with the model.
- **Imbalance options:** none, class weights (default), SMOTE (training data only, via
  imbalanced-learn), random undersampling of the majority class.
- **Hyperparameters:** Defaults, Quick search (RandomizedSearchCV, n_iter=10, 3-fold on train),
  or Manual (form generated from Appendix D).
- **Evaluation:** tune on validation; compute final metrics **once** on test: per-class P/R/F1,
  macro-F1, weighted-F1, accuracy (secondary), ROC-AUC (one-vs-rest), PR-AUC, confusion matrix
  (counts and normalised), training time, inference time per 1,000 rows, model size, and
  feature importance (native or permutation).
- **Binary tasks:** choose the decision threshold that maximises F1 on validation; store it.
- **Anomaly models** (Isolation Forest, optional PyTorch autoencoder): trained on Benign
  training rows only; threshold = chosen percentile (default 99th) of validation Benign scores;
  report attack-vs-benign metrics plus detection rate per attack class.
- **DistilBERT (optional):** do not train on CPU in-app. Provide "Export Colab notebook" that
  generates a ready `.ipynb` plus a zipped train/val/test CSV. The fine-tuned model is imported in Phase 5.
- Reproducibility: fixed seeds; the same config gives the same metrics (within 0.001).

### Frontend (GUI)
- **Training** page as a 4-step wizard: FeatureSet, Algorithms (checkboxes filtered by task),
  Settings (imbalance, tuning mode, seed, sample cap), Review and Start.
- Experiment page: runs table with a status, progress bar, and macro-F1 for each run; live log panel; cancel.
- Run detail: metric cards, confusion-matrix heatmap, per-class F1 bars, ROC and PR curves,
  feature-importance chart, hyperparameters, logs.
- Compare view: pick 2-4 runs, side-by-side table and grouped bar chart; export CSV.

### Acceptance criteria
- On a 300k-row CIC-IDS2017 FeatureSet, Logistic Regression, Random Forest and XGBoost train
  and appear in the compare view (guideline: under 15 minutes total on an 8 GB laptop).
- Isolation Forest trains and reports per-attack detection rates.
- The URL task trains at least 3 models; the text task trains at least 2.
- Cancel stops a run cleanly; the same seed reproduces metrics.

### GUI test script
1. Training, CIC FeatureSet, select LogReg + RF + XGBoost, class weights, Defaults, start.
2. Watch the logs. 3. Open the XGBoost run and read the confusion matrix. 4. Compare all three.
5. Start an Isolation Forest run. 6. Repeat for the URL FeatureSet.

### What the student should understand
Macro-F1 versus accuracy; how to read a confusion matrix; overfitting and why tuning uses the
validation split; why anomaly detectors train on benign traffic only; what each algorithm does.

---

## Phase 5: Model Registry and Activation

**Goal:** manage trained models and choose which ones power detection.

**Prerequisites:** Phase 4.

### Backend
- `models` table (Appendix A). "Save to registry" writes a bundle folder:
  `model.joblib` (full pipeline), `metadata.json` (task, feature list **in order**, label map,
  threshold, metrics, dataset version, FeatureSet config, library versions, created), and an
  auto-generated `MODEL_CARD.md`.
- **Activation slots:** `network_supervised`, `network_anomaly`, `phishing_url`, `phishing_text`.
  One active model per slot, rollback to the previous one, and a smoke test on 100 test rows at activation.
- **Phishing ensemble:** weighted average of the URL and text models, or a stacking meta-model
  (Logistic Regression) trained on validation predictions and evaluated on test.
- **Threshold tuning:** returns the precision/recall/false-positive-rate curve on validation for binary models.
- **Import/export:** model bundle as `.zip`, validated (metadata schema, library versions,
  feature list). Optional import of a Colab DistilBERT model folder.
- **Batch predict:** upload a CSV and get a predictions CSV. Schema mismatches return a message
  listing missing and extra columns.
- Inference service `app/ml/inference.py` that loads active models once and caches them.

### Frontend (GUI)
- **Models** page: registry table (name, task, macro-F1, created, active badge), activate and
  rollback buttons, model card viewer.
- Threshold tuner: slider over the curve, live precision/recall/FPR numbers, save.
- Ensemble builder; import/export buttons; Batch predict playground.

### Acceptance criteria
- A model is active in each slot you have trained; active models survive a restart.
- A mismatched CSV gives a clear error. Export, delete, then import restores the model with identical predictions.
- The threshold slider updates the numbers live and the saved threshold is used by inference.

### GUI test script
1. Models, save the best network run, activate it. 2. Save and activate the URL model.
3. Tune the URL threshold to reach recall of at least 0.95 and save it. 4. Export the model,
delete it, re-import it. 5. Batch predict with the exported test split.

### What the student should understand
Model versioning; why the feature order is stored; the precision/recall trade-off behind a threshold.

---

## Phase 6: Phishing Scanner

**Goal:** a user-facing scanner that explains its decisions.

**Prerequisites:** Phase 5 (active `phishing_url`; `phishing_text` optional).

### Backend
- `POST /api/scan/url`, `POST /api/scan/email` (text or `.eml`), `POST /api/scan/batch` (CSV job).
- Pipeline: validate and normalise, then model probability (ensemble if configured), then a
  verdict: **Safe** (< 0.40), **Suspicious** (0.40 to threshold), **Phishing** (>= threshold).
  Bands are configurable.
- **Explanations:** SHAP top-5 contributions for the URL model mapped to plain-language
  sentences (Appendix E.1 mapping); for text, top contributing tokens (coefficient x TF-IDF),
  returned with character offsets for highlighting.
- **Threat-intel enrichment** (Appendix C), run in parallel with a 3 s timeout each and cached
  for 24 h: Google Safe Browsing, PhishTank, OpenPhish (local copy of the feed refreshed every
  12 h), URLhaus (malware), and optionally AbuseIPDB for the resolved IP. Each result is
  `listed`, `not_listed`, `unavailable` or `not_configured`.
- Show the model verdict and the intel results **side by side**; never hide a disagreement.
- **Safety:** analyse the URL string only. Never fetch or open the suspicious page by default.
- Store a `ScanResult` in history; create an `Alert` (source `phishing`) when the verdict is Phishing.
- **Feedback loop:** "Report false positive / false negative" stores feedback; export all
  feedback as a new dataset for retraining.

### Frontend (GUI)
- **Phishing Scanner** page with tabs URL / Email / Batch. Result card: probability gauge
  (green/amber/red), verdict, reasons list, threat-intel chips, latency.
- Email view highlights suspicious tokens and links.
- History table with filters and feedback buttons; batch results downloadable.

### Acceptance criteria
- A current OpenPhish URL is flagged; `https://www.google.com/` is Safe.
- Reasons are readable by a non-technical person. Missing API keys degrade to `not_configured`.
- Single-URL latency is under 1 s without intel. A batch of 1,000 URLs completes as a job with a CSV.
- Feedback creates a downloadable dataset.

### GUI test script
1. Scanner, paste a fresh URL from the OpenPhish feed, scan. 2. Scan `https://www.google.com/`.
3. Paste a phishing-style email and look at the highlighted tokens. 4. Run a batch of 100 URLs.
5. Mark one result as a false positive and export feedback.

### What the student should understand
How the ensemble combines models; SHAP intuition; why ML and blocklists complement each other
(blocklists miss brand-new URLs; ML generalises but can be wrong).

---

## Phase 7: Network Analyzer

**Goal:** detect DoS/DDoS, brute force and port scanning in flow CSVs, PCAP files and
(optionally) live traffic.

**Prerequisites:** Phase 5 (active `network_supervised`; `network_anomaly` optional).

### Modes
- **A. Flow CSV:** upload a CSV in the training schema, run a schema check, predict with the
  active supervised and anomaly models, and show the results.
- **B. PCAP:** upload `.pcap/.pcapng`, run a flow-extraction job, compute the Appendix E.3
  live-compatible features, and predict. Use a Python extractor (Scapy or dpkt) with
  bidirectional 5-tuple flows and a 120 s idle timeout. The features must match E.3 names and
  units exactly. Add a **parity/drift check**: warn in the GUI when more than 20 % of flows have
  features outside the training range (dataset shift).
- **C. Live capture (optional, advanced):** choose an interface and BPF filter, start/stop.
  Needs administrator rights plus Npcap (Windows) or libpcap. Runs in a separate process;
  finished flows are predicted and streamed. Show packets/s, flows/s and CPU. If permissions
  are missing, show a friendly explanation instead of an error trace.
- **Lab dataset builder:** label a PCAP by time windows from an attack log (start, end, attack
  type) to create a new `network_flow` dataset with preset "Threatifier lab". Because it uses the
  same extractor, models retrained on it work much better on PCAP/live traffic.

### Rule-based detectors (baseline and explanation)
- Port scan: one source contacts more than N distinct destination ports (default 50) within T seconds (default 30).
- SYN flood: SYN rate to one destination above R/s (default 200) with a low SYN-ACK completion ratio.
- Brute force: more than K short connections (default 20 in 60 s) from one source to ports 21/22/3389 or a login endpoint.
- Rule alerts use source `ids-rule`, so Phase 10 can compare ML against the rules.

### Alert aggregation
Group flows with the same predicted class and the same source within 60 s into one alert with
flow count, first/last seen, top destination ports and mean confidence.

### Frontend (GUI)
- **Network Analyzer** page with tabs Flow CSV / PCAP / Live / Lab builder.
- Results: summary cards per class, a timeline of flows by predicted class, a top-talkers
  chart, and a flow table (src, dst, dport, proto, duration, class, confidence, anomaly score,
  rule hits) with CSV export.
- **Lab Guide** panel (static help): isolated VM network setup and safe example commands
  (nmap, a low-rate hping3 SYN flood, hydra against a test account you created), aimed **only**
  at a lab VM, plus the attack-log form.

### Acceptance criteria
- Analysing the exported test split in Mode A reproduces the Phase 4 test macro-F1 within 1 %.
- A sample PCAP is processed; the drift warning appears when appropriate.
- Rule detectors fire on a lab port-scan PCAP. Alert aggregation keeps the alert count small.
- Live mode starts/stops when permitted and explains clearly when it is not.

### GUI test script
1. Network Analyzer, Flow CSV, upload the test split, compare metrics. 2. Upload a lab PCAP
containing an nmap scan and see PortScan alerts from both the model and the rules.
3. Build a lab dataset from the PCAP plus the attack log. 4. (Optional) Start live capture on the lab interface.

### What the student should understand
Packets versus flows; the feature contract; dataset shift and why CIC-trained models can
struggle on your own traffic; rules versus ML.

---

## Phase 8: Security Dashboard, Alerts and Correlation

**Goal:** one place to monitor, triage and correlate everything.

**Prerequisites:** Phases 6 and 7.

### Backend
- WebSocket `/api/ws/events` pushes new alerts, incident updates and job updates.
- Correlation engine (Appendix G) runs whenever an alert is created. It is idempotent
  (re-processing never duplicates incidents), and its windows are configurable.
- Endpoints: alert list with filters (severity, source, class, status, time), bulk
  acknowledge/resolve, alert detail with evidence; incident list/detail, status changes, notes.
- Optional notifications: Telegram bot or SMTP email for high/critical, with a "Send test" button.

### Frontend (GUI)
- **Dashboard:** KPI cards (alerts in 24 h, open incidents, scans today, active model macro-F1),
  alerts over time (stacked by class), top source IPs, latest incidents, model status, system health.
- **Alerts:** filterable table, bulk actions, and a detail drawer (flows, features, SHAP
  reasons, intel chips, rule hits).
- **Incidents:** list and detail with a timeline of linked alerts, combined risk score, status
  workflow (open, investigating, resolved, false positive) and notes.
- Live updates with automatic reconnect and a small "live" indicator.

### Acceptance criteria
- A phishing alert and a network alert for the same host within the window create exactly one
  `possible_compromise` incident.
- New alerts appear without refreshing the page.
- Correlation has 6+ unit tests, including events just inside and just outside the time windows.

### GUI test script
1. Open the Dashboard in one tab. 2. In another, scan a phishing URL with host `10.0.0.5`
(host field in advanced options), then analyse a PCAP with traffic from `10.0.0.5`.
3. Watch the incident appear live, open it and follow the timeline.

### What the student should understand
Correlation and combined risk scoring; alert fatigue and why aggregation matters; the incident workflow.

---

## Phase 9: Users, Security and Settings

**Goal:** make the platform safe to demo and share.

**Prerequisites:** Phase 8.

### Backend
- First-launch setup wizard creates the admin. Roles: `admin` (everything), `analyst`
  (scan, analyse, triage), `viewer` (read only).
- Auth: password hashing (argon2 or bcrypt), JWT access token (30 min) plus refresh token
  (7 days, httpOnly cookie for the web app), personal access tokens for the extension and mobile app.
- Protect every route except `/api/health` and `/api/auth/*`, including the WebSocket.
- Hardening: rate-limit scan endpoints (e.g. 30/min/user), upload type and size checks, zip-slip
  and zip-bomb protection, CSV-injection-safe exports (prefix cells starting with `= + - @`), CORS
  locked to the frontend origin, security headers, and an audit log (who trained, activated,
  deleted, or changed settings).
- Settings stored server-side; API keys masked after saving; a "Test connection" endpoint per key.

### Frontend (GUI)
- Login page, setup wizard, user menu, user management (admin).
- **Settings:** API keys (masked, test buttons), verdict bands, correlation windows, default
  sample cap, notifications, data retention, and a privacy notice explaining what is stored.
- Audit log viewer.

### Acceptance criteria
- Unauthenticated calls return 401; a viewer gets 403 when training.
- Tests cover zip-slip, rate limiting and CSV-injection escaping.
- Saved keys are never returned in plaintext. The audit log records key actions.

### GUI test script
1. Restart with a fresh database and complete the setup wizard. 2. Create a viewer account and
confirm training is blocked. 3. Add a Google Safe Browsing key and click "Test connection".
4. Open the audit log.

### What the student should understand
Hashing versus encryption; how JWT works; role-based access control; the OWASP risks this phase mitigates.

---

## Phase 10: Reports and Evaluation

**Goal:** turn experiments into evidence for the thesis in one click.

**Prerequisites:** Phase 4 (full value after Phase 8).

### Backend
- Report generator (python-docx; matplotlib charts embedded as images; PDF export via
  LibreOffice if available, otherwise DOCX only with a note). Sections: dataset description and
  provenance, cleaning report, class distributions, model comparison tables, confusion matrices,
  ROC/PR curves, feature importances, ML vs rules comparison, live/PCAP results, and
  auto-generated limitations (e.g. "trained on a 300k-row stratified sample").
- Extra evaluations as jobs: cross-dataset generalisation (train on CIC, test on the lab dataset
  with the same contract), phishing ensemble ablation, and a latency benchmark (N requests,
  p50/p95/p99).
- Export charts as PNG and tables as CSV and LaTeX.

### Frontend (GUI)
- **Reports** page: select experiments/runs and sections, generate, then download; a list of past reports.
- **Evaluation** tab with buttons for each extra evaluation and result charts.

### Acceptance criteria
- A generated report opens in Word with every selected section, and its numbers match the GUI.
- The benchmark and ablation jobs run and are included in reports.

### GUI test script
1. Reports, select the network and URL experiments, generate a DOCX, open it.
2. Run the latency benchmark and regenerate the report with it included.

### What the student should understand
How to present results honestly: always the same test split, macro-F1 with per-class numbers,
and explicit limitations.

---

## Phase 11: Mobile App and Chrome Extension (optional)

**Goal:** extra clients that use the same API.

**Prerequisites:** Phase 9 (personal access tokens).

### Mobile (Flutter, Android first)
- Screens: server URL + login (or token), Scan (paste URL, QR scanner, Android share target),
  Result (gauge, verdict, reasons, intel chips), Alerts and Incidents lists, Incident detail, Settings.
- Updates by polling (every 15 s) or WebSocket; push notifications via Firebase Cloud Messaging are optional.
- The phone must reach the backend: same Wi-Fi using the computer's LAN IP (backend started
  with `--host 0.0.0.0`), or a tunnel. Explain this in the app's settings screen.

### Chrome extension (Manifest V3)
- Background service worker scans the active tab's URL (not page content) with a personal
  access token, sets a coloured badge, caches results for 10 minutes; popup shows the verdict
  and reasons; options page for server URL and token. Minimal permissions, each explained.

### Acceptance criteria
- On an Android device or emulator: scan a URL and a QR code, see the result, see alerts update.
- The extension badge turns red on a known phishing test URL.

---

## Phase 12: Packaging, Testing and Demo

**Goal:** a project that installs cleanly on another computer and demos smoothly.

**Prerequisites:** all required phases (0-10).

- Polish the start scripts (clear error messages for a missing Python/Node, port already in use).
- Optional Docker Compose (backend + frontend served by nginx).
- **Demo mode:** a synthetic sample dataset generator (clearly labelled "synthetic, for UI demo
  only") so the UI can be shown without downloading CIC data. Do not redistribute CIC datasets.
- End-to-end checklist (optionally automated with Playwright): upload, clean, features, train,
  activate, scan, analyse PCAP, dashboard, report.
- In-app **Help** page summarising how to use each page.
- `README.md` with screenshots, a Mermaid architecture diagram, setup, troubleshooting and dataset download instructions.
- `docs/DEMO_SCRIPT.md`: a 10-minute defence demo, step by step.
- Fresh-clone test on a second computer (or a new folder) using only the README.

### Acceptance criteria
- A fresh clone runs with the start script by following only the README.
- The end-to-end checklist passes. `pytest` and `npm run build` pass. No secrets in the repo.

---

# Appendices

## Appendix A: Data contracts (minimum fields)

- **Dataset:** id, name, type (`network_flow|phishing_url|phishing_text`), preset, label_column,
  provenance (json), status, created_at.
- **DatasetVersion:** id, dataset_id, tag (`v0-raw`, `v1-clean`, ...), parent_version_id,
  recipe (json), split_strategy, seed, paths {raw|train|val|test}, report (json), row_counts, created_at.
- **Job:** id, type, status (`queued|running|succeeded|failed|cancelled`), progress (0-100),
  message, logs (text), params (json), result (json), error, created_at, started_at, finished_at.
- **FeatureSet:** id, dataset_version_id, task (`network|phishing_url|phishing_text`),
  feature_names (ordered list), config (json), live_compatible (bool), created_at.
- **Experiment / Run:** experiment(id, name, feature_set_id, settings); run(id, experiment_id,
  algorithm, params, status, metrics (json), artifacts_path, threshold, durations, job_id).
- **ModelRecord:** id, name, task, slot, run_id, bundle_path, metadata (json), metrics_summary,
  is_active, activated_at, created_at.
- **ScanResult:** id, kind (`url|email`), input_hash, input_preview, probability, verdict,
  reasons (list), intel (json), model_ids, latency_ms, host, user_id, created_at.
- **Alert:** id, source (`phishing|ids|ids-anomaly|ids-rule`), alert_type, severity
  (`low|medium|high|critical`), score (0-1), explanation (list of strings), host, src_ip, dst_ip,
  evidence (json), status (`new|acknowledged|resolved|false_positive`), incident_id, created_at.
- **Incident:** id, type, host, first_seen, last_seen, alert_ids, combined_score, severity,
  status, notes, created_at.

## Appendix B: Dataset presets

**CIC-IDS2017** (label column `Label`; column names have leading spaces; `Fwd Header Length`
duplicated; infinity values in `Flow Bytes/s` and `Flow Packets/s`). The "MachineLearningCSV"
version has no Timestamp/IP columns, so use stratified random split with the warning banner.
The "GeneratedLabelledFlows" version has them, so use the temporal split.

| Original label | Target |
|---|---|
| BENIGN | Benign |
| DoS Hulk, DoS GoldenEye, DoS slowloris, DoS Slowhttptest, DDoS | DoS/DDoS |
| PortScan | PortScan |
| FTP-Patator, SSH-Patator | BruteForce |
| Web Attack Brute Force | exclude by default (toggle to BruteForce) |
| Bot, Web Attack XSS, Web Attack Sql Injection, Infiltration, Heartbleed | exclude |

Attack days: Tuesday = FTP/SSH-Patator; Wednesday = DoS (and Heartbleed); Friday afternoon =
PortScan and DDoS (separate files); Monday = benign only. **Never split train/test by day**:
classes would be missing from training. Use the temporal-per-file split.

**CSE-CIC-IDS2018** (abbreviated column names such as `Tot Fwd Pkts`; the preset must include a
rename map to the CIC-IDS2017 canonical names in Appendix E.3; one file contains repeated header rows).
- Benign, then Benign; FTP-BruteForce, SSH-Bruteforce, then BruteForce;
  DoS attacks-GoldenEye/Slowloris/SlowHTTPTest/Hulk, DDoS attacks-LOIC-HTTP, DDOS attack-LOIC-UDP,
  DDOS attack-HOIC, then DoS/DDoS; Brute Force -Web, Brute Force -XSS, SQL Injection,
  Infilteration, Bot, then exclude. No dedicated PortScan label.

**CIC-DDoS2019** (label column `Label`; many sub-types; very large files, so always use the sample cap).
- BENIGN, then Benign; every other label (e.g. DrDoS_DNS, DrDoS_LDAP, DrDoS_MSSQL, DrDoS_NetBIOS,
  DrDoS_NTP, DrDoS_SNMP, DrDoS_SSDP, DrDoS_UDP, Syn, TFTP, UDP-lag, WebDDoS, Portmap), then DoS/DDoS.
  Keep the sub-type in `_orig_label` for per-sub-type reporting.

**UNSW-NB15** (official training-set/testing-set CSVs; label columns `label` (0/1) and `attack_cat`).
- Normal, then Benign; DoS, then DoS/DDoS; Reconnaissance, then PortScan (approximation, note it in
  the report); all other categories, then exclude. No clean BruteForce class. **Different feature
  schema from CIC: never mix with CIC data.** Use the official train/test files as given.

**Phishing URL:** columns `url`, `label` (`phishing|legitimate`), `source`, `collected_at`. Split: group by domain.

**Phishing email:** `.eml` files or CSV with `text`/`body`/`subject` and `label`. Split: stratified random after dedup.

## Appendix C: Free data sources and APIs

Verify every endpoint against the official docs at build time. Keys go in Settings, never in code.

| Source | Use | Access |
|---|---|---|
| OpenPhish Community Feed | Phishing URLs (label phishing); local lookup list | Free, no key. `https://openphish.com/feed.txt` (also github.com/openphish/public_feed). Updated every 12 h; limited fields. |
| PhishTank | Verified phishing URLs dump + URL check API | Free app key (registration may be limited; if unavailable, fall back to OpenPhish plus a Kaggle/Mendeley phishing URL CSV). Dump: `http://data.phishtank.com/data/<APP_KEY>/online-valid.csv` (JSON also available; updated hourly). Docs: phishtank.com/api_info.php |
| Tranco list | Benign domains (label legitimate) | Free, no key. `https://tranco-list.eu/top-1m.csv.zip` |
| URLhaus (abuse.ch) | **Malware** URLs (not phishing); enrichment only | Free Auth-Key from auth.abuse.ch. Export: `https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH_KEY>/recent.csv`; lookup: `POST https://urlhaus-api.abuse.ch/v1/url/` with header `Auth-Key`. |
| Google Safe Browsing | URL reputation check | Free API key (Google Cloud), non-commercial use. Prefer v5 if available; v4 `threatMatches:find` as fallback. |
| AbuseIPDB | IP reputation (scan/brute-force sources, phishing hosts) | Free key, 1,000 checks/day. `GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90`, header `Key`. |

Network datasets (downloads, no API exists for attack traffic):
- CIC-IDS2017: https://www.unb.ca/cic/datasets/ids-2017.html (Kaggle mirrors available)
- CSE-CIC-IDS2018: https://www.unb.ca/cic/datasets/ids-2018.html and https://registry.opendata.aws/cse-cic-ids2018/
- CIC-DDoS2019: https://www.unb.ca/cic/datasets/ddos-2019.html
- UNSW-NB15: https://research.unsw.edu.au/projects/unsw-nb15-dataset

Email text: Nazario phishing corpus (monkey.org/~jose/phishing/), SpamAssassin public corpus,
Enron email dataset (benign).

## Appendix D: Algorithms and defaults

| Task | Algorithm | Key defaults (Quick search ranges in brackets) |
|---|---|---|
| network | Logistic Regression | multinomial, C=1.0 [0.01-10], max_iter=2000, scaled |
| network | Random Forest | n_estimators=200 [100-400], max_depth=None [10-40], min_samples_leaf=1 [1-5], n_jobs=-1 |
| network | XGBoost | n_estimators=300 [200-600], max_depth=8 [4-12], learning_rate=0.1 [0.03-0.3], tree_method=hist |
| network | MLP (sklearn) | hidden (128,64), early_stopping=True, scaled |
| network-anomaly | Isolation Forest | n_estimators=200, contamination="auto", benign-only training |
| network-anomaly | Autoencoder (PyTorch, optional) | N-64-32-16-32-64-N, ReLU, MSE, Adam 1e-3, early stopping, benign-only |
| phishing_url | Logistic Regression, Random Forest, XGBoost | as above, binary; one-hot `tld` with rare TLDs grouped as "other" |
| phishing_text | TF-IDF + Logistic Regression | word 1-2 grams, max_features=50,000, min_df=3, C=4 |
| phishing_text | TF-IDF + LinearSVC (calibrated) | same TF-IDF, C=1 |
| phishing_text | TF-IDF + Multinomial NB | alpha=0.1 |
| phishing_text | DistilBERT (Colab export) | distilbert-base-uncased, max_len 256, 3 epochs, lr 2e-5 |

## Appendix E: Feature definitions

### E.1 URL features and plain-language reasons
`url_length, host_length, path_length, query_length, num_dots, num_hyphens, num_underscores,
num_digits, num_at, num_question, num_equals, num_percent, num_slashes, has_ip_host, has_port,
uses_https, subdomain_count, tld (categorical), is_punycode, host_entropy (Shannon),
digit_ratio, path_depth, suspicious_keyword_count (login, verify, secure, account, update,
bank, confirm, password, signin, wallet; editable), brand_in_subdomain (editable brand list),
shortener_domain, parse_error`, optional `domain_age_days`.

Reason mapping examples (only for features pushing towards phishing):
- has_ip_host=1: "The link uses a raw IP address instead of a domain name."
- is_punycode=1: "The domain uses look-alike international characters."
- subdomain_count>=3: "The address has an unusually long chain of subdomains."
- suspicious_keyword_count>=2: "The link contains words often used in credential theft (e.g. login, verify)."
- brand_in_subdomain=1: "A well-known brand name appears in the subdomain, not the real domain."
- uses_https=0: "The link does not use a secure (HTTPS) connection."
- url_length>100: "The link is unusually long, which can hide its real destination."
- domain_age_days<30: "The domain was registered very recently."

### E.2 Email handcrafted features
`url_count, distinct_domains_in_links, link_text_mismatch (displayed URL differs from real href),
reply_to_differs, sender_domain_mismatch, urgency_word_count (urgent, immediately, suspended,
verify, limited time; editable), money_word_count, attachment_count, has_html_form,
exclamation_count, uppercase_ratio, max_url_phishing_prob` (from the URL model, if active).

### E.3 Live-compatible network feature contract (canonical CIC-IDS2017 names)
The Phase 7 extractor must compute exactly these features, with the same names and units:
`Flow Duration` (microseconds), `Total Fwd Packets`, `Total Backward Packets`,
`Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Fwd Packet Length Max`,
`Fwd Packet Length Min`, `Fwd Packet Length Mean`, `Fwd Packet Length Std`,
`Bwd Packet Length Max`, `Bwd Packet Length Min`, `Bwd Packet Length Mean`,
`Bwd Packet Length Std`, `Flow Bytes/s`, `Flow Packets/s`, `Flow IAT Mean`, `Flow IAT Std`,
`Flow IAT Max`, `Flow IAT Min`, `Fwd IAT Total`, `Fwd IAT Mean`, `Fwd IAT Std`, `Fwd IAT Max`,
`Fwd IAT Min`, `Bwd IAT Total`, `Bwd IAT Mean`, `Bwd IAT Std`, `Bwd IAT Max`, `Bwd IAT Min`,
`FIN Flag Count`, `SYN Flag Count`, `RST Flag Count`, `PSH Flag Count`, `ACK Flag Count`,
`URG Flag Count`, `Min Packet Length`, `Max Packet Length`, `Packet Length Mean`,
`Packet Length Std`, `Packet Length Variance`, `Down/Up Ratio`, `Average Packet Size`,
`Init_Win_bytes_forward`, `Init_Win_bytes_backward`; optional `Destination Port`.

Definitions follow CICFlowMeter conventions (forward = direction of the first packet;
IAT = inter-arrival time in microseconds; packet length = IP payload length as CICFlowMeter
computes it). Parity with the original Java CICFlowMeter is approximate, so the GUI must show
drift warnings, and the Lab dataset builder is the recommended way to get reliable live detection.

## Appendix F: GUI design

- Layout: fixed left sidebar (icons + labels), top bar (status pill, live indicator, user menu),
  content area with page title, short description and a help "?" tooltip.
- Sidebar order: Dashboard, Datasets, Cleaning, Features, Training, Models, Phishing Scanner,
  Network Analyzer, Alerts, Incidents, Reports, Settings, System, Help.
- Light and dark themes. Severity colours: low = slate, medium = amber, high = orange,
  critical = red. Verdict colours: Safe = green, Suspicious = amber, Phishing = red.
- Every long action shows a progress bar and log panel; every destructive action asks for
  confirmation; every empty state explains what to do next ("No datasets yet: click Add dataset").
- Tables: sortable, filterable, paginated, CSV export. Charts: Recharts with axis labels and tooltips.
- Accessibility: keyboard navigable, labels on inputs, colour never the only signal (add icons/text).

## Appendix G: Correlation rules and severity

- **R1 possible_compromise:** a `phishing` alert and any `ids*` alert for the same host within
  10 minutes, giving severity high (critical if the combined score >= 0.9).
- **R2 attack_campaign:** 3+ `ids*` alerts of the same alert_type from the same src_ip within
  2 minutes, grouped into one incident, severity from the highest alert.
- **R3 brute_force_escalation:** a BruteForce alert followed by a successful-looking long
  session from the same src_ip to the same dst port within 15 minutes, giving severity critical.
- **R4 scan_then_attack:** a PortScan alert followed by a DoS/DDoS or BruteForce alert from the
  same src_ip within 30 minutes, giving severity high.
- Combined score = 1 - product(1 - score_i), capped at 0.99.
- Alert severity defaults: score >= 0.9 critical, >= 0.75 high, >= 0.5 medium, otherwise low;
  DoS/DDoS at least high; rule-only alerts at most medium unless confirmed by ML.
- Host mapping: a phishing scan's `host` is the client IP (or the host entered in advanced
  options); IDS alerts use `src_ip` for outbound activity and `dst_ip` for inbound attacks
  (store both and match on either).
