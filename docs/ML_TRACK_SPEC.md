# Threatifier ML Track (supervisor requirements) - Spec for Claude Code

Status: DRAFT for the student to review. Written 2026-11-16. It adds Phases 13A to 13D to
`docs/BUILD_PLAN.md`. Nothing here is built yet. Follow `CLAUDE.md` exactly: one phase at a
time, plan first, `PROGRESS.md` updated, no claim without running it.

## 0. Why this track exists

The supervisor (Mohammed Ramzi, Oct 19 2026) asked for:
1. Email phishing detection (the text task was paused during the hackathon).
2. A separate live AI for network traffic and for phishing.
3. A system that builds its own CSV dataset and retrains itself.
4. Higher accuracy (0.86 to 0.97).

Current state (from `PROGRESS.md`, verify before starting):
- Phase 4: URL and network tasks trained; **text task not built**.
- Phase 6: URL scanner only; **email scan, batch scan, feedback loop cut**.
- Phase 7: **Mode A (flow files) only**; no PCAP extractor, no Lab dataset builder.
- Live mode (live-lite, live-dns): **rules only**, no ML on live traffic, because the models
  need exact CICFlowMeter features that a quick live extractor would not reproduce.

## 1. Rules for every phase in this track (reminders, not new rules)

- Detection scope unchanged: network `Benign, DoS/DDoS, BruteForce, PortScan`; phishing
  `legitimate, phishing`. Do not add classes without asking.
- One feature schema per model. Never mix CIC-IDS2017 features with lab-extracted features in
  one training set. A model trained on lab-extracted flows is a NEW model with its own
  feature list (Appendix E.3), registered separately.
- No leakage: dedupe before splitting, fit preprocessors on train only, drop IPs/ports/
  timestamps, and **split by capture session or source, not by random flow/email** (see 13B, 13A).
- Honest metrics: per-class P/R/F1, macro-F1, confusion matrix. Always say which split a number
  is from. Never present a lab-test number next to the CIC temporal-test number as if equal.
- Listen-only: live code never sends packets (the existing pytest check stays and must also
  cover every new file that imports scapy).
- Human in the loop: a retrained model is NEVER activated automatically.
- Use one git branch per phase (`ml-13a-email`, `ml-13b-flows`, ...). 13A and 13B are
  independent and may be built in parallel in separate sessions; merge one at a time.

## 2. Decisions that belong to the student (ask her, do not choose silently)

D1. Email corpora: use Nazario phishing + SpamAssassin ham (+ Enron ham)? Or only some?
D2. Which exact metric and which split means "0.97"? (See section 7.)
D3. Which attack types to generate in the lab beyond nmap port scans (hydra brute force
    against a test account, low-rate hping3 DoS)? Each needs her approval before generating.
D4. Retraining: manual button only, or also an optional scheduled retrain (default off)?
D5. Where do lab PCAPs come from: captured by tcpdump inside the Kali/victim VMs (sees all
    VM-to-VM traffic) or by Threatifier on the host adapter (sees only traffic to or from the
    laptop, 192.168.56.1)? Recommended: tcpdump in the VMs for dataset building (see 13B).

---

## Phase 13A: Email Phishing Detection (text task)

**Goal:** train, register and use a text model; scan an email from the GUI with highlighted
reasons.

**Prerequisites:** Phase 5 done. (Phase 6 URL scanner exists and is untouched.)

### Backend
- Dataset: preset "Phishing email" (Appendix B): `.eml` files or CSV with `text/body/subject`
  and `label`. Parse `.eml` with the standard `email` library; keep subject + plain-text body +
  extracted links; **strip raw headers from the model text** (Received/Message-ID formats
  differ per corpus and would leak the source).
- Cleaning: dedupe (exact and near-duplicate by normalised text hash), drop empty bodies,
  language note. Split: stratified random after dedup (Appendix B) **plus a source-held-out
  check**: report metrics when one corpus is held out entirely. A big gap means the model learns
  the corpus (era, style), not phishing. Show that gap in the GUI.
- Features (Phase 3 text): TF-IDF config stored; vectoriser fitted on train only; handcrafted
  features from Appendix E.2 (`url_count, link_text_mismatch, urgency_word_count, ...`).
  `max_url_phishing_prob` only if the URL model is active (and documented).
- Training (Phase 4 text): TF-IDF + Logistic Regression, TF-IDF + calibrated LinearSVC,
  Multinomial NB (Appendix D). Same reports as other tasks. DistilBERT stays optional/Colab.
- Registry (Phase 5): register as `phishing_text`; threshold tuned on validation.
- Scanner (Phase 6 email part): `POST /api/scan/email` (text or `.eml`), verdict bands as for
  URLs, top contributing tokens with character offsets, links extracted and also scored by the
  existing URL scanner. Analyse text only; never fetch links. Create an `Alert` (source
  `phishing`) on Phishing, with host = the recipient/host field the user enters.
- Feedback: "false positive / false negative" button stores feedback (feeds 13C).

### Frontend
- Phishing Scanner gets an **Email** tab: paste text or drop `.eml`; result card with gauge,
  verdict, highlighted tokens, link list with URL verdicts.
- Training/Features pages already support the text task: add what is missing, do not redo them.

### Acceptance criteria
- The text task trains at least 2 models; per-class metrics and confusion matrix shown.
- Source-held-out result is displayed next to the random-split result.
- A known phishing email is flagged; a normal email is Safe; a malformed `.eml` gives a clear
  error, not a crash.
- Same seed reproduces metrics within 0.001.

### GUI test script
1. Dataset Hub: add the email corpora. 2. Cleaning, Features (text), Training: 2+ models.
3. Registry: activate the best. 4. Scanner, Email tab: paste a phishing email, read the
highlights. 5. Drop a normal `.eml`. 6. Mark one false positive.

### What the student should understand
Why raw headers leak the corpus; random split vs source-held-out; what TF-IDF + linear model
learns; why email accuracy on public corpora overstates real-world accuracy.

---

## Phase 13B: Live-Compatible Flow Extractor and Lab Dataset Builder (network)

**Goal:** turn packets (PCAP or live) into the exact Appendix E.3 features, build a labelled
lab dataset from real attacks in the VM lab, and train a model that can run on live traffic.

**Prerequisites:** Phase 7 done (Mode A). Lab VMs exist (Kali attacker 192.168.56.101,
victim 192.168.56.102, host 192.168.56.1).

### Backend
- `services/flow_extractor.py`: bidirectional flows from packets (Scapy, already in the stack),
  5-tuple, forward = direction of the first packet, **120 s idle timeout plus FIN/RST end**,
  all features of Appendix E.3 with CICFlowMeter conventions (IAT in microseconds, etc.).
  Pure function over packets, so it works offline (PCAP) and live (stream).
- Correctness tests: synthetic PCAPs built in pytest with hand-computed expected values for
  every feature group (counts, lengths, IAT, flags, window sizes), plus edge cases (one-packet
  flow, retransmission, out-of-order, UDP, ICMP ignored, huge flow). A feature the extractor
  cannot reproduce faithfully must be dropped from the "live-compatible" list and the reason
  written in `PROGRESS.md`.
- Phase 7 Mode B: upload `.pcap/.pcapng`, run extraction as a job, score with the active
  `network_live` model, and show the **drift warning** (more than 20 % of flows outside the
  training range).
- **Lab dataset builder:** inputs = PCAP(s) + an **attack log** (start, end, source IP,
  attack type, scenario id). Label rule: flow inside an attack window AND source/destination
  matches the log, then the attack class; benign periods = flows outside every window.
  Output a new `network_flow` dataset, preset "Threatifier lab", **E.3 schema only**.
  Store `scenario_id` and `session_id` per flow.
- **Split by session** (one capture run = one unit), never by random flow. Many near-identical
  flows from one scan would otherwise land in train and test. Needs enough independent runs;
  the builder reports runs per class and refuses to split if a class has fewer than 3 sessions.
- Class balance report: nmap scans produce thousands of flows, benign little. Show it and
  offer the existing imbalance options.
- Training: reuse Phase 4 with the "Live-compatible features only" toggle. Register as
  `network_live` (separate from `network_supervised`).
- **Live ML scoring (the "separate live AI for network")**: new Live mode "Live flows" next to
  "Live (rules only)": sniff TCP/UDP on the chosen interface, assemble flows, flush finished or
  idle flows every few seconds, score with `network_live`, create alerts through the existing
  alert/correlation code. Cap memory (max open flows, drop counter shown). Rules keep running
  beside the model and stay labelled `ids-rule`.
- Documented limitation to put in the app and the report: capturing on the host adapter sees
  only traffic to or from the laptop (192.168.56.1); traffic between two VMs never reaches
  it. For dataset building prefer `tcpdump -i eth1 -w scenario.pcap` inside Kali or the
  victim, then upload the PCAP.

### Frontend
- Network Analyzer tabs: Flow CSV / **PCAP** / Live (rules only) / **Live flows** /
  **Lab builder**. Lab builder form: PCAP upload, attack-log table (add rows), preview of the
  label counts per class and per session, then "Build dataset".
- Lab Guide panel (Phase 7): safe commands for the lab only (nmap, low-rate hping3, hydra
  against a test account the student created), plus the tcpdump command.

### Acceptance criteria
- Extractor unit tests pass; the feature list excluded as "not reproducible" is documented.
- A lab PCAP with an nmap scan produces PortScan-labelled flows; a benign PCAP produces Benign.
- Lab dataset builds with the E.3 schema, with per-class and per-session counts.
- A model trained on it is registered as `network_live`, and Live flows mode shows a
  prediction for generated test traffic, with the drift check active.
- Mismatched feature lists are refused with a clear message (existing rule).

### GUI test script
1. Capture with tcpdump in Kali during a scan; copy the PCAP to the laptop. 2. Lab builder:
upload, add the attack-log row, build. 3. Features (live-compatible), Training, Registry.
4. Live flows: start, run a scan from the victim to the laptop, see the alert.

### What the student should understand
Why a model trained on CIC flows cannot score live flows unchanged; how the extractor defines
a flow; why labels come from the attack log; why session-level split matters; what the host
can and cannot see in VirtualBox host-only.

---

## Phase 13C: Self-Built Datasets and Retraining

**Goal:** the system collects labelled data from its own use and the lab, builds versioned
datasets, retrains on demand, compares the candidate with the active model on frozen test
sets, and only the student can activate it.

**Prerequisites:** 13A and 13B done (at least the lab builder).

### Backend
- **Collectors** (append-only, each record keeps provenance: source, time, session):
  - Phishing URL: scan feedback (false positive / negative), lab click events (URL, host, time,
    ground-truth label from the lab log), optionally the periodic OpenPhish refresh.
  - Phishing email: feedback records from 13A.
  - Network: lab dataset builder outputs from 13B.
- **Dataset build job:** exports a CSV/parquet version (Dataset Hub), dedupes against existing
  data, never overwrites a previous version, writes a manifest (row counts, class counts,
  time range, sources).
- **Frozen reference test sets:** created once and marked read-only: (a) the existing CIC
  temporal test for CIC-schema models, (b) a lab session hold-out for lab-schema models, (c) an
  email source-held-out set. Retraining never touches them. Show the **temporal shift** as a
  reported number, not hidden.
- **Retrain job:** same algorithms and defaults as the active model, new dataset version,
  fixed seed, writes a candidate run. Comparison page: candidate vs active on every frozen
  set, per-class table and confusion matrices side by side. Lineage stored: dataset version,
  git commit, seed, metrics.
- **Activation:** manual button with a confirmation that lists the metric changes. If a class
  gets worse by more than a set margin, show a red warning (default margin 2 points F1).
  No silent auto-activation. Optional scheduled retrain (decision D4): it only creates a
  candidate and a notification.
- Safety: collected data from the lab only; no personal data in datasets; email bodies from
  real inboxes are NOT collected.

### Frontend
- **Data Collection** page: counts per source and class, "Build dataset version",
  "Retrain" (choose task), jobs with progress.
- **Compare candidate** page; **Activate** button with confirmation.

### Acceptance criteria
- Build a dataset version from lab data and feedback; the manifest is correct.
- Retrain produces a candidate; the comparison is shown on all frozen sets; the active model
  is unchanged until the student confirms.
- Same dataset version and seed reproduce the same metrics within 0.001.
- Frozen sets are provably unused in training (a test asserts no overlap by hash/session).

### GUI test script
1. Data Collection: build a version. 2. Retrain the URL model. 3. Compare vs active.
4. Activate, then check the Registry shows the new active model and lineage.

### What the student should understand
Why frozen test sets matter; why self-collected lab data has a different distribution (and
what that does to numbers); why retraining must stay human-approved; reproducibility.

---

## Phase 13D: Live Phishing AI (optional, after 13A and 13C)

**Goal:** the live phishing detector uses the trained models on what it sees, in a way that
respects privacy.

- DNS watch already scores hostnames through the URL pipeline (live-dns). Extend only if the
  student asks: email text is NOT sniffed from the network; the live email path is
  "scan this email" (13A) and a possible read-only IMAP/mailbox integration, which needs
  explicit student approval, privacy review and credentials stored per the Secrets rule.
- Keep the false-positive controls (org trusted list, reputation layer).
- Do not build this phase before the student decides what "live email detection" must mean
  for the demo (decision D6).

---

## 7. Accuracy target (0.97): read this before promising it

- Today: network macro-F1 on the CIC **temporal** test is about 0.86 (random forest); the
  gap to validation (about 0.999) is temporal shift, not tuning. The honest URL score is about
  0.80 (the 0.86 figure was inflated by hosting-platform URLs).
- Reaching 0.97 on a split that has no shift (random split, or the lab's own hold-out) is
  easy and proves little. Reaching 0.97 on the CIC temporal test would be a real result and is
  not guaranteed by retraining.
- Therefore the report must define, in one sentence, which metric on which split is the
  "0.97" claim, and also report the others. Never tune on the test sets. If the target is
  not reached on the hard split, say so with the evidence.

## 8. Order and effort (realistic, subject to the student's decisions)

1. 13A (email) and the 13B extractor can start in parallel on separate branches.
2. 13B lab dataset builder needs real lab scans, so it follows the lab work.
3. 13C needs both. 13D only if time remains.
4. Feature freeze is Dec 7, 2026. If time runs short, cut 13D first, then the scheduled
   retrain, then DistilBERT. Do not cut the lab dataset builder or the retrain comparison:
   they are what the research needs.
