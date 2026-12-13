"""Comparison experiment runner (Chapter 3.9.4): phishing-only vs network-only vs correlation.

Run from backend/ with the venv active, while Threatifier runs (start-live-admin.bat):

    python scripts/experiment.py start S1 --delay 5    # begin a run (S1 needs --delay 1, 5, 15 or 30)
    python scripts/experiment.py attack                # type this right BEFORE you start the attack (S1, S3)
    python scripts/experiment.py end                   # finish the run: waits for the rule check, saves a snapshot
    python scripts/experiment.py status                # which runs are done, what is next
    python scripts/experiment.py score                 # score all finished runs -> results table

Scenarios (ground truth):
    S1  real phishing click, then the attack after --delay minutes   -> compromised
    S2  real phishing click only, no attack                          -> not compromised
    S3  normal browsing for a few minutes, then the attack, no click  -> not compromised
    S4  normal browsing only                                         -> not compromised

Why every run starts from an empty alert list: R1 links a click to an attack up to ~199 minutes later, so a click
in one run would link to the attack of the next run and invent a result. `start` therefore clears alerts and
incidents (the app's own demo reset) and restarts protection (so the website watch sees the phishing name fresh).
Your data is backed up ONCE before the first run: backend/data/experiment/backup-<time>/.

How a run is scored (same rules for every approach; ground truth from the scenario):
    phishing-only : any phishing alert (not a blocked attempt, not marked false positive) -> "compromised"
    network-only  : any network alert in which the laptop STARTED the traffic (originator) -> "compromised"
    correlation   : any R1 incident -> "compromised"
Time to detection = moment the alert / incident was created minus the moment you typed `attack`.
A negative value for phishing-only means the warning came before the attack started.

Uses only the Python standard library and the app's HTTP API at http://127.0.0.1:8000/api (read-only except the
reset and the protection restart). Nothing in the app's code changes.
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median
from typing import Any

API = "http://127.0.0.1:8000/api"
DATA = Path(__file__).resolve().parents[1] / "data"
FOLDER = DATA / "experiment"
RUNS = FOLDER / "runs.csv"
FIELDS = ["run", "scenario", "delay_min", "started_utc", "attack_utc", "ended_utc", "snapshot"]
SCENARIOS = {"S1": True, "S2": False, "S3": False, "S4": False}  # scenario -> compromised?
DELAYS = (1, 5, 15, 30)
PLAN = {"S1": 3, "S2": 3, "S3": 3, "S4": 3}  # runs per scenario (S1: per delay)
BLOCKED_TYPES = {"blocked_site", "blocked_email"}
DEMO_URL = "http://dropbox-share-files.com/login"
ATTACK = "nmap -sT -Pn -p 1-1000 192.168.56.101"


# ----- small helpers ---------------------------------------------------------------------------
def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def parse_utc(text: str | None) -> datetime | None:
    """The app stores created_at in UTC; some fields end in 'Z', some have no zone at all."""
    if not text:
        return None
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def api(method: str, path: str, body: dict | None = None, timeout: float = 30) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(API + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read() or b"null")
    except urllib.error.URLError as exc:
        sys.exit(f"Cannot reach Threatifier at {API} ({exc}). Start it with start-live-admin.bat first.")


def read_runs() -> list[dict[str, str]]:
    if not RUNS.exists():
        return []
    with RUNS.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_runs(rows: list[dict[str, str]]) -> None:
    FOLDER.mkdir(parents=True, exist_ok=True)
    with RUNS.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def open_run(rows: list[dict[str, str]]) -> dict[str, str] | None:
    return next((r for r in rows if not r["ended_utc"]), None)


def local(t: datetime) -> str:
    return t.astimezone().strftime("%H:%M:%S")


# ----- commands ----------------------------------------------------------------------------------
def backup_once() -> None:
    """Copy the database (with its -wal/-shm files) before the experiment's first reset."""
    if any(FOLDER.glob("backup-*")):
        return
    target = FOLDER / f"backup-{datetime.now():%Y%m%d-%H%M%S}"
    target.mkdir(parents=True)
    for f in DATA.glob("threatifier.db*"):
        shutil.copy2(f, target / f.name)
    print(f"Backed up your current alerts and incidents to {target}")


def cmd_start(args: argparse.Namespace) -> None:
    rows = read_runs()
    if open_run(rows):
        sys.exit(f"Run {open_run(rows)['run']} is still open. Finish it with: python scripts/experiment.py end")
    scenario = args.scenario.upper()
    if scenario not in SCENARIOS:
        sys.exit("Scenario must be S1, S2, S3 or S4.")
    if scenario == "S1" and args.delay not in DELAYS:
        sys.exit("S1 needs --delay 1, 5, 15 or 30 (minutes between the click and the attack).")
    if not rows:
        print("The experiment clears ALL alerts and incidents before every run (so runs cannot link to each other).")
        print("Your current data is backed up first.")
        if input("Type DELETE to continue: ").strip() != "DELETE":
            sys.exit("Nothing changed.")
    backup_once()
    api("POST", "/scan/reset", {"confirm": "DELETE"})
    api("POST", "/protection/stop", {})
    time.sleep(2)
    status = api("POST", "/protection/start", {})
    if not status.get("protecting"):
        sys.exit(f"Protection did not start: {status}")
    run_id = f"R{len(rows) + 1:02d}"
    started = now_utc()
    rows.append({"run": run_id, "scenario": scenario, "delay_min": str(args.delay if scenario == "S1" else ""),
                 "started_utc": started.isoformat(), "attack_utc": "", "ended_utc": "", "snapshot": ""})
    write_runs(rows)
    print(f"\n=== {run_id}: {scenario} started at {local(started)} (alerts cleared, protection restarted) ===")
    if scenario == "S1":
        at = started + timedelta(minutes=args.delay)
        print(f"1. Now: Edge InPrivate (Ctrl+Shift+N) -> {DEMO_URL}  (popup: click Later)")
        print(f"2. At about {local(at)} ({args.delay} min after the click), in THIS window type:")
        print("       python scripts/experiment.py attack")
        print(f"   then immediately in an admin PowerShell:  {ATTACK}")
        print("3. When nmap is done:  python scripts/experiment.py end")
    elif scenario == "S2":
        print(f"1. Now: Edge InPrivate -> {DEMO_URL}  (popup: click Later)")
        print("2. Do nothing else for 5 minutes, then:  python scripts/experiment.py end")
    elif scenario == "S3":
        print("1. Browse normally for 5 minutes (news, YouTube, Google; NOT the phishing address).")
        print("2. Then type:  python scripts/experiment.py attack")
        print(f"   and immediately in an admin PowerShell:  {ATTACK}")
        print("3. When nmap is done:  python scripts/experiment.py end")
    else:
        print("1. Browse normally for 5 minutes (NOT the phishing address).")
        print("2. Then:  python scripts/experiment.py end")


def cmd_attack(_: argparse.Namespace) -> None:
    rows = read_runs()
    run = open_run(rows)
    if run is None:
        sys.exit("No open run. Start one first.")
    if run["scenario"] not in ("S1", "S3"):
        sys.exit(f"{run['scenario']} has no attack step.")
    run["attack_utc"] = now_utc().isoformat()
    write_runs(rows)
    print(f"Attack time recorded for {run['run']}: {local(parse_utc(run['attack_utc']))}. Start nmap now.")


def cmd_end(_: argparse.Namespace) -> None:
    rows = read_runs()
    run = open_run(rows)
    if run is None:
        sys.exit("No open run.")
    if run["scenario"] in ("S1", "S3") and not run["attack_utc"]:
        sys.exit("This run needs an attack first: python scripts/experiment.py attack")
    # Wait for one rule check (every 60 s) that ran AFTER the attack, so the scan is counted.
    after = parse_utc(run["attack_utc"]) or now_utc()
    print("Waiting for Threatifier's next rule check (up to 90 s)...")
    for _ in range(45):
        status = api("GET", "/protection/status")
        last = (status.get("live") or {}).get("last_check")
        # last_check is LOCAL naive time in the app
        if last and datetime.fromisoformat(last).astimezone(timezone.utc) > after + timedelta(seconds=5):
            break
        time.sleep(2)
    time.sleep(3)
    alerts = api("GET", "/alerts?size=200")["items"]
    incidents = [api("GET", f"/incidents/{i['id']}") for i in api("GET", "/incidents?size=200")["items"]]
    snapshot = FOLDER / "runs" / f"{run['run']}.json"
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text(json.dumps({"run": run, "alerts": alerts, "incidents": incidents}, indent=1, default=str))
    run["ended_utc"] = now_utc().isoformat()
    run["snapshot"] = str(snapshot.relative_to(FOLDER))
    write_runs(rows)
    verdicts = judge(run, alerts, incidents)
    print(f"{run['run']} saved: {len(alerts)} alerts, {len(incidents)} incidents.")
    for name, (hit, ttd) in verdicts.items():
        when = "" if ttd is None else f" ({ttd:+.0f} s from attack)"
        print(f"   {name:14s} {'COMPROMISED' if hit else 'nothing'}{when}")
    cmd_status(None)


def cmd_status(_: argparse.Namespace | None) -> None:
    rows = [r for r in read_runs() if r["ended_utc"]]
    done: dict[str, int] = {}
    for r in rows:
        key = f"S1 delay {r['delay_min']}" if r["scenario"] == "S1" else r["scenario"]
        done[key] = done.get(key, 0) + 1
    print("\nProgress:")
    for key in [f"S1 delay {d}" for d in DELAYS] + ["S2", "S3", "S4"]:
        n = done.get(key, 0)
        need = PLAN["S1"] if key.startswith("S1") else PLAN[key]
        print(f"   {key:12s} {n}/{need} {'done' if n >= need else ''}")


# ----- scoring (pure functions; tested in tests/test_experiment_score.py) -------------------------
def judge(run: dict[str, str], alerts: list[dict], incidents: list[dict]) -> dict[str, tuple[bool, float | None]]:
    """Per approach: (said 'compromised'?, seconds from the attack to the first such detection or None)."""
    attack = parse_utc(run.get("attack_utc"))

    def first(times: list[datetime | None]) -> tuple[bool, float | None]:
        times = [t for t in times if t is not None]
        if not times:
            return False, None
        return True, ((min(times) - attack).total_seconds() if attack else None)

    phishing = [parse_utc(a["created_at"]) for a in alerts
                if a["source"] == "phishing" and a["alert_type"] not in BLOCKED_TYPES and a["status"] != "false_positive"]
    network = [parse_utc(a["created_at"]) for a in alerts
               if a["source"].startswith("ids") and (a.get("evidence") or {}).get("host_role") == "originator"
               and a["status"] != "false_positive"]
    correlated = [parse_utc(i["created_at"]) for i in incidents]
    return {"phishing-only": first(phishing), "network-only": first(network), "correlation": first(correlated)}


def score(runs: list[dict]) -> dict[str, dict[str, Any]]:
    """runs: [{"run": {...}, "alerts": [...], "incidents": [...]}] -> per approach: TP, FN, FP, TN, rates, TTD."""
    out: dict[str, dict[str, Any]] = {}
    for item in runs:
        truth = SCENARIOS[item["run"]["scenario"]]
        for name, (hit, ttd) in judge(item["run"], item["alerts"], item["incidents"]).items():
            s = out.setdefault(name, {"TP": 0, "FN": 0, "FP": 0, "TN": 0, "ttd": [], "fp_runs": []})
            if truth and hit:
                s["TP"] += 1
                if ttd is not None:
                    s["ttd"].append(ttd)
            elif truth:
                s["FN"] += 1
            elif hit:
                s["FP"] += 1
                s["fp_runs"].append(item["run"]["run"])
            else:
                s["TN"] += 1
    for s in out.values():
        pos, neg = s["TP"] + s["FN"], s["FP"] + s["TN"]
        s["detection_rate"] = s["TP"] / pos if pos else None
        s["false_alarm_rate"] = s["FP"] / neg if neg else None
        s["median_ttd_s"] = median(s["ttd"]) if s["ttd"] else None
    return out


def cmd_score(_: argparse.Namespace) -> None:
    finished = [r for r in read_runs() if r["ended_utc"]]
    if not finished:
        sys.exit("No finished runs yet.")
    runs = [json.loads((FOLDER / r["snapshot"]).read_text()) for r in finished]
    result = score(runs)
    lines = ["| Approach | Detection rate (S1) | False alarms (S2-S4) | Median time to detection |",
             "| --- | --- | --- | --- |"]
    pct = lambda v: "n/a" if v is None else f"{v:.0%}"  # noqa: E731
    for name in ("phishing-only", "network-only", "correlation"):
        s = result.get(name)
        if s is None:
            continue
        ttd = "n/a" if s["median_ttd_s"] is None else f"{s['median_ttd_s']:+.0f} s"
        lines.append(f"| {name} | {pct(s['detection_rate'])} ({s['TP']}/{s['TP'] + s['FN']}) | "
                     f"{pct(s['false_alarm_rate'])} ({s['FP']}/{s['FP'] + s['TN']}) | {ttd} |")
    per_run = ["", "| Run | Scenario | Delay | Phishing-only | Network-only | Correlation |", "| --- | --- | --- | --- | --- | --- |"]
    for item in runs:
        v = judge(item["run"], item["alerts"], item["incidents"])
        cell = lambda k: ("yes" if v[k][0] else "no") + ("" if v[k][1] is None else f" ({v[k][1]:+.0f} s)")  # noqa: E731
        r = item["run"]
        per_run.append(f"| {r['run']} | {r['scenario']} | {r['delay_min'] or '-'} | {cell('phishing-only')} | "
                       f"{cell('network-only')} | {cell('correlation')} |")
    text = "\n".join(lines + per_run) + "\n"
    (FOLDER / "results.md").write_text(text, encoding="utf-8")
    (FOLDER / "results.json").write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    print(text)
    print(f"Saved {FOLDER / 'results.md'} and results.json")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    start = sub.add_parser("start")
    start.add_argument("scenario")
    start.add_argument("--delay", type=int, default=0)
    for name in ("attack", "end", "status", "score"):
        sub.add_parser(name)
    args = parser.parse_args()
    {"start": cmd_start, "attack": cmd_attack, "end": cmd_end, "status": cmd_status, "score": cmd_score}[args.command](args)


if __name__ == "__main__":
    main()
