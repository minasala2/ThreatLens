# Phase 14: Simple Mode UI - Spec for Claude Code

Status: DRAFT written 2026-11-19 from the student's decisions. Not built yet. Follow `CLAUDE.md`:
plan first, wait for `go`, small steps, run pytest + `npm run build`, update `PROGRESS.md`.
Branch: `ui-simple`. Build this BEFORE the ML track (`docs/ML_TRACK_SPEC.md`); ML pages land in
Expert mode.

## Why
Supervisor and student: the UI is too complicated (12+ sidebar pages, many settings). The demo
and daily use must be a few buttons. Detection logic does NOT change; this is a UI layer.

## Student decisions (fixed)
1. Advanced pages are HIDDEN behind an Expert mode, not deleted.
2. Simple mode has 3 screens: Home, Check, Incidents.
3. "Start protection" picks the network adapter automatically and remembers it.

## Mode switch
- Setting `ui_mode` = `simple` (default) | `expert`, stored in the existing `app_settings` table
  (same pattern as `live_home_net`). `GET/PUT /api/settings/ui-mode`.
- Simple mode sidebar: Home, Check, Incidents, Settings (4 items). Expert mode sidebar: today's
  full sidebar plus the three Simple screens at the top.
- Toggle lives in Settings ("Expert mode: show datasets, training, models and analyzers").
  Expert-only routes stay reachable by URL in Simple mode (no 404), so links from incidents
  still work, but they are not in the menu.

## Screen 1: Home (`/home`, the new index route in Simple mode)
- Big status banner: SAFE (green) / THREAT DETECTED (red) = any open incident. Reuse the
  existing dashboard status logic.
- ONE primary button: **Start protection** / **Stop protection**.
- Under it, 3 small facts only: "Watching: <adapter name> (<ip>)", "Websites checked: N",
  "Last check: hh:mm". No interface list, no HOME_NET field, no DNS checkbox.
- "Latest incidents" list (max 5) with severity, host, one-line title, link to detail.
- Keep the existing siren / alert sound toggle (one small icon button).

## Screen 2: Check (`/check`)
- One text area + one **Check** button. Auto-detect input: a single URL -> URL scanner;
  multi-line text / pasted email -> email scanner if `phishing_text` is active, otherwise show
  "Email checking is not available yet" and still check every link found in the text with the
  URL scanner.
- Optional, collapsed "Which computer clicked it?" field (Host IP) defaulting to this laptop's
  protected IP. No date field (time = now).
- Result card: big verdict (Safe / Suspicious / Phishing), probability gauge, top 3 reasons in
  plain language. "Details" expander shows the existing full result.

## Screen 3: Incidents (`/incidents`, existing page simplified)
- List: severity, host, title, time, status. Click -> existing incident detail (timeline).
- Two actions only on each incident: **Mark false alarm** (existing false-positive action) and
  **Resolve**. Notes stay inside the detail page.

## Backend: one-click protection
- `POST /api/protection/start` -> chooses settings and calls the EXISTING live start code
  (`services/live_capture.py`, `services/live_dns.py`). Nothing new in the capture itself.
  - Capture interface: the saved one (`protection_iface` in `app_settings`) if it still exists;
    else the first non-loopback interface whose description contains "Host-Only" (VirtualBox
    lab); else the default-route interface. Save the choice.
  - HOME_NET: the chosen interface's IPv4 network as /24 (e.g. 192.168.56.0/24) plus this
    laptop's current IPs as /32. Save it.
  - DNS watch: ON, on `default_dns_iface` (Wi-Fi). If DNS watch fails, protection still starts
    and Home shows "Website watch unavailable: <reason>".
  - If live capture fails (Npcap, admin), return the friendly message the Live panel already
    produces; Home shows it with "Fix in Settings".
- `POST /api/protection/stop`, `GET /api/protection/status` (wraps live status + DNS counts +
  chosen adapter name/IP + open incident count).
- Settings page (Simple section): "Network adapter" dropdown to override the auto choice, and
  "Reset to automatic". This is the ONLY place the adapter can be changed in Simple mode.
- Bug this also fixes: the Live panel form resets to the loopback adapter after navigating
  away. In Expert mode, make the Live panel show the RUNNING settings from `/api/live/status`
  when capture is running, instead of the defaults.

## Do not change
- Detection, correlation, alert aggregation, models, thresholds.
- Expert pages (Datasets ... Network Analyzer, Alerts) except the Live panel bug fix above.
- Listen-only safety; the pytest no-send check must still pass.

## Acceptance criteria
- Fresh start in Simple mode shows 4 menu items; Expert toggle shows all pages; the choice
  survives a backend restart.
- Start protection with one click: Home shows "Watching: VirtualBox Host-Only (192.168.56.1)";
  a scan from Windows to Kali (`nmap -sT -Pn -p 1-1000 192.168.56.101`) after a phishing check
  of host 192.168.56.1 produces an incident visible on Home within ~1 minute.
- Check: a phishing URL shows Phishing; `https://www.google.com/` shows Safe; pasted email text
  shows the "not available yet" note plus link verdicts (until 13A exists).
- Mark false alarm removes the incident (existing behaviour).
- Navigating Home -> Check -> Home does not reset anything; Expert Live panel shows running
  settings.
- pytest passes (new tests for adapter auto-pick order and HOME_NET derivation); `npm run build`
  clean.

## GUI test script
1. Open the app: 4 menu items. 2. Home: Start protection; read "Watching: ...".
3. Check: paste `http://dropbox-share-files.com/login` (host = this laptop), Check.
4. Wait 6 minutes after any earlier scan, run the nmap command on Windows.
5. Home: THREAT DETECTED with the new incident. 6. Incidents: open it, Mark false alarm.
7. Settings: turn on Expert mode, see all pages; turn it off again.

## What the student should understand
Why the UI was split (audience: demo users vs the researcher); that the Start button only
chooses settings and reuses the existing capture code; why the adapter choice matters in
VirtualBox (host sees only traffic to/from itself); where to change it if the lab changes.
