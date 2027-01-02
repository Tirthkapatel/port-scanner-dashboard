# PortScope — Port Scanner + Web Dashboard

A small, honest TCP port scanner with a clean local dashboard.
It makes plain TCP connections — the same connection any client would
make — so it needs **no root/admin rights**, sends no crafted packets,
and has **zero dependencies**: Python 3.10+ standard library only.

> ⚠️ Only scan hosts you own or have written permission to test.
> Scanning other people's systems without permission can be illegal.

![PortScope dashboard](assets/dashboard-desktop.png)

## Features

- **Dashboard** — dark-first UI with a light theme toggle, loading
  skeletons, empty and error states, fully responsive (phone to
  desktop) and keyboard friendly. Subtle entrance/result motion
  respects `prefers-reduced-motion`, and results print cleanly
  (form and buttons are hidden on paper).
- **Common ports preset** — 28 well-known ports (SSH, HTTP/S, databases,
  dev servers…) or a custom spec like `22,80,8000-8010`.
- **Open / closed / filtered** classification with service names and
  per-port response time.
- **Service banners** — open ports show what the service itself says
  (e.g. `SSH-2.0-OpenSSH_9.6`, or an HTTP status line + `Server:` header).
  Greeting-first services are only listened to; HTTP-family ports get one
  harmless `HEAD` request; TLS ports are never probed in plaintext.
  Banners are sanitised and length-capped. CLI: `--no-banners` to skip.
- **Scan history** — the last 20 scans are kept in your browser only
  (the server stores nothing), with view, one-click re-scan, delete, and
  a "newly open / no longer open" change summary versus the previous
  scan of the same host. Large scans save only their open ports.
- **Risk hints** — open Telnet, FTP, SMB, RDP, VNC, database, Redis,
  Elasticsearch or MongoDB ports get a plain-language "worth a second
  look" note (clear-text passwords, check authentication…). A hint is a
  prompt to check, not a vulnerability finding.
- **Export** — download the current results as JSON or CSV from the
  dashboard, or print CSV from the CLI with `--csv`. Banner text is
  quoted safely, so commas and quotes cannot break the columns.
- **Concurrent scanning** — a thread pool keeps even a 4,096-port scan
  quick, with a per-port timeout you control.
- **CLI included** — same engine, table, `--json` or `--csv` output.
- **Local by default** — the dashboard binds to `127.0.0.1`, so the
  scanner is never exposed to your network.

## Quick start

```bash
git clone https://github.com/Tirthkapatel/port-scanner-dashboard.git
cd port-scanner-dashboard
python3 app.py
# open http://127.0.0.1:8765
```

Use another port with `PORTSCOPE_PORT=9000 python3 app.py`.

### Command line

```bash
python3 -m scanner.cli 127.0.0.1                    # common ports
python3 -m scanner.cli localhost --ports 22,80,8000-8010 --all
python3 -m scanner.cli 127.0.0.1 --json
python3 -m scanner.cli 127.0.0.1 --csv > scan.csv
```

## Why Python standard library only?

A connect scan needs exactly one thing — sockets — and Python's standard
library already has sockets, threads and an HTTP server. Skipping
frameworks means `python3 app.py` works on any machine with Python,
nothing to install, nothing to break. The dashboard is plain
HTML/CSS/JavaScript for the same reason.

## Project structure

```
app.py              Dashboard server (stdlib http.server, 127.0.0.1 only)
scanner/
  core.py           Port-spec parsing, host resolution, concurrent scanner
  cli.py            Command-line interface
static/
  index.html        Dashboard page
  styles.css        Design system (dark-first, one primary colour)
  app.js            Scan flow, results + history rendering, theme toggle
  history.js        Pure scan-history logic (unit-tested in Node)
  report.js         Pure JSON/CSV export logic (unit-tested in Node)
tests/
  test_scanner.py   unittest suite (localhost only)
  test_history.js   Node tests for history logic
  test_report.js    Node tests for export formatting
```

## Tests

```bash
python3 -m unittest discover -s tests -v
node tests/test_history.js
node tests/test_report.js
```

## Roadmap

- [x] Core scanner engine + CLI
- [x] Dashboard with common/custom ports, theme toggle
- [x] Service banner grabbing for open ports
- [x] Scan history with one-click re-scan
- [x] Export results (JSON / CSV)
- [x] Risk hints for exposed services (e.g. open Telnet/Redis)
- [x] Accessibility pass (AA contrast, skip link, screen-reader scan announcements)

## License

[MIT](LICENSE) © Tirth Kapatel
