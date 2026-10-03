# Free APIs and Datasets

Reference sheet from the supervisor (dated 2026-09-27). Text copy of `Free_APIs_and_Datasets.docx`, made so Claude Code can read it.

## Overview

Phishing detection can use live, free lookup APIs. Network attack detection (DDoS, brute force, port scanning) has no live API, so training uses pre-captured, labelled datasets from universities. On the network side, a live API is only used to look up an IP's reputation after the fact.

## 1. Phishing detection: free live APIs

Live API calls are for the single-URL scan feature. Training data comes from bulk exports (PhishTank, URLhaus).

| Service | What it provides | Free tier | Key required | Link |
|---|---|---|---|---|
| URLhaus (abuse.ch) | Live feed and lookup API for malicious/phishing URLs | Free for reasonable use | No (sheet says no; BUILD_PLAN says a free abuse.ch Auth-Key) | https://urlhaus.abuse.ch/api/ |
| PhishTank | Check a URL against a crowd-verified phishing DB; full data dump | Free; tighter limits without a key | Optional, recommended | https://www.phishtank.net/api_info.php |
| OpenPhish Community Feed | Plain-text list of active phishing URLs, refreshed every 12 h | Free | No | https://openphish.com/phishing_feeds.html |
| Google Safe Browsing v4 | Checks a URL against Google's phishing/malware lists | Free, generous daily quota | Yes (Google Cloud key) | https://developers.google.com/safe-browsing/v4 |
| AbuseIPDB | IP reputation lookup | 1,000 checks/day | Yes | https://www.abuseipdb.com/api.html |

## 2. Phishing detection: training datasets

| Dataset | Contents | Link |
|---|---|---|
| PhishTank verified archive | Bulk confirmed phishing URLs (free registration) | https://www.phishtank.net/ |
| UCI Phishing Websites | Pre-extracted features, phishing vs legitimate (baseline only) | https://archive.ics.uci.edu/dataset/327/phishing+websites |
| Nazario Phishing Corpus | Raw phishing email text (mbox files) | https://monkey.org/~jose/phishing/ |
| Enron Email Dataset | Genuine business email (benign class) | https://www.cs.cmu.edu/~enron/ |
| SpamAssassin Public Corpus | Labelled spam and ham email | https://spamassassin.apache.org/old/publiccorpus/ |
| Kaggle phishing URL datasets | Ready-made labelled CSVs | https://www.kaggle.com/datasets?search=phishing+url |

## 3. Network detection: DDoS, brute force, port scanning

| Dataset | Covers | Link |
|---|---|---|
| CIC-IDS2017 | DoS/DDoS, port scan, FTP/SSH brute force, botnet, infiltration, benign | https://www.unb.ca/cic/datasets/ids-2017.html |
| CSE-CIC-IDS2018 | Same families, larger; on AWS Open Data | https://www.unb.ca/cic/datasets/ids-2018.html , https://registry.opendata.aws/cse-cic-ids2018/ |
| CIC-DDoS2019 | DDoS sub-types (SYN, UDP, reflection) | https://www.unb.ca/cic/datasets/ddos-2019.html |
| UNSW-NB15 | Broader attack set, lighter files | https://research.unsw.edu.au/projects/unsw-nb15-dataset |

Kaggle mirrors listed by the supervisor: CIC-IDS2017 https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset , CIC-DDoS2019 https://www.kaggle.com/datasets/dhoogla/cicddos2019 , UNSW-NB15 https://www.kaggle.com/datasets/dhoogla/unswnb15

## 4. Supervisor's recommendation

Use CIC-IDS2017 as the base dataset. Add CIC-DDoS2019 only for more DDoS variety in the Phase 6 anomaly comparison. UNSW-NB15 is a fallback if CIC-IDS2017 is too large.

## Project decisions on top of this sheet (Mina)

- CIC-IDS2017 is downloaded from UNB as **GeneratedLabelledFlows**, not from the Kaggle mirror, because the correlation research needs Src IP, Dst IP and Timestamp. (The Kaggle mirror is likely the MachineLearningCSV version, which has none of them. Check: the first column must be `Flow ID`, not `Destination Port`.)
- UNSW-NB15 is not a replacement for CIC-IDS2017. The correlation test case is the CIC-IDS2017 Infiltration scenario.
- AbuseIPDB lookups are for the live demo only. CIC-IDS2017 uses private lab IPs.
- API keys go only in a git-ignored `.env` or in Settings, and are never committed.
