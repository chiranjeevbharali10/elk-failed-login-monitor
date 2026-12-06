# Screenshot checklist

Take these **after** you run `python generator/generate_logs.py`, wait about 30 s, and then run
`python generator/generate_logs.py --live --attack-now` (so the alert has fired).
Log in at <http://localhost:5601> as `elastic`. Save the files in `docs/screenshots/` with the names shown.

Tips: use a wide browser window (≥ 1600 px) and Kibana's light theme. Close the
"Help us improve the Elastic Stack" banner (**Dismiss**) first. For a full-page dashboard
capture use Chrome DevTools (F12 → Ctrl+Shift+P → "Capture full size screenshot") or
the dashboard's **Full screen** button.

| # | File name | Where | What must be visible |
|---|---|---|---|
| 1 | `01-docker-stack.png` | Terminal: `docker compose ps -a` | es01, kibana, logstash, filebeat **Up (healthy)**; setup and kibana-setup **Exited (0)**. |
| 2 | `02-verify-script.png` | Terminal: `python scripts/verify.py` | All lines **PASS** and "ALL CHECKS PASSED". This proves the parsing is correct. |
| 3 | `03-dashboard-full.png` | Dashboards → **SSH Failed Login Monitoring** | The whole dashboard: KPI row, over-time chart, spike chart, top IPs table, usernames, countries, external successes, alert history. Time picker **Last 24 hours** visible. |
| 4 | `04-failed-logins-over-time.png` | Same dashboard, top half | Close-up of **Failed logins over time**. The tall bar (about 400) is the brute-force spike on bastion-01. |
| 5 | `05-total-24h-and-top-ips.png` | Same dashboard | KPI **Total failed logins** + **Top 10 source IPs** table (185.220.101.47 = 400 at the top, with country and ASN). |
| 6 | `06-spike-vs-threshold.png` | Same dashboard | **Spike detection** chart: peaks above the red dashed threshold line (20). |
| 7 | `07-compromise.png` | Same dashboard, bottom | **Successful logins from external IPs** showing 103.152.118.20 → `deploy` on bastion-01. This is the "unusual pattern" story. |
| 8 | `08-discover-failed-logins.png` | Discover, data view *SSH auth logs*, query `tags:failed_login` | The document list, with one document expanded to show the parsed fields (`source.ip`, `user.name`, `event.action: ssh_login_failed`, `source.geo.country_name`, `tags: failed_login`). |
| 9 | `09-alert-rule-definition.png` | Stack Management → **Rules** → click the rule → **Edit** (or the details page) | The rule settings: index `auth-logs-*`, query, **count > 20**, **grouped over top 10 source.ip**, **last 5 minutes**, **check every 1 minute**. |
| 10 | `10-alert-fired.png` | Stack Management → Rules → the rule → **Alerts** tab | An **Active** alert whose ID is `194.26.29.113` (the live attacker). |
| 11 | `11-alert-history-panel.png` | Dashboard, bottom panel (or Discover on *Failed-login alert history*) | The document written by the Index connector: source IP, failed count, timestamp. |
| 12 | `12-connectors.png` | Stack Management → **Connectors** | The two connectors (Server log, Index). |
| 13 | `13-dev-tools-query.png` | Dev Tools → Console | Query **#4 (brute force)** or **#5 (compromise)** from `queries/dev-tools-queries.txt` with its result on the right. |
| 14 | `14-rbac-viewer.png` (optional) | Log out, log in as `viewer` | The menu shows only Dashboards. Shows that roles are enforced. |
| 15 | `15-architecture.png` | `docs/architecture.png` | Already done. Just include it. |

Optional extra for the logs story: `docker logs kibana 2>&1 | findstr "SSH BRUTE FORCE"`
(PowerShell) or `| grep` (bash). This shows the Server log connector output.
