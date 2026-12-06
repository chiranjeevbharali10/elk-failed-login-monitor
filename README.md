# SSH Failed-Login Monitoring with the ELK Stack

Detect, visualise and alert on failed SSH logins (brute force, password spraying,
compromise) with **Elasticsearch, Logstash, Kibana and Filebeat 8.19**, all running locally
in Docker Compose.

```
logs/<host>/auth.log ──► Filebeat ──► Logstash ──► Elasticsearch ──► Kibana
 (3 servers, generated)   (ship)       (parse,      (auth-logs-*      (dashboard,
                                        filter,      daily indices)    alert rule,
                                        tag, enrich)                   users/roles)
```

| Deliverable | Where |
|---|---|
| Architecture + implementation explanation | this README, sections 2–6 |
| Config files and scripts | `docker-compose.yml`, `setup/`, `logstash/`, `filebeat/`, `generator/`, `kibana/`, `scripts/` |
| How failed logins are identified | [section 6](#6-how-failed-logins-are-identified) |
| How the alert is configured | [section 7](#7-alert-logic) |
| Dashboard | `kibana/failed-logins-dashboard.ndjson` (auto-imported), built by `kibana/build_dashboard.py` |
| Manual click-by-click fallback | `docs/manual-kibana-steps.md` |
| Screenshots | [section 13](#13-screenshots) (files in `docs/screenshots/`) |
| Multi-cluster diagram + talking points | `docs/architecture.png`, `docs/architecture.drawio`, `docs/diagram-talking-points.md` |
| Elasticsearch queries | `queries/dev-tools-queries.txt` (run all with `python scripts/run_queries.py`) |

---

## 1. Overview

**Goal:** collect authentication logs from several servers, pick out failed login attempts,
show them on a dashboard, and raise an alert when one source IP fails too often in a short time.

**Log type chosen: Linux SSH auth logs (`/var/log/auth.log`)** rather than web-server 401s, because:
1. **SSH brute force is the classic security monitoring case** (MITRE ATT&CK T1110). Every
   internet-facing Linux server sees it within minutes of going online.
2. **The messages say exactly what happened.** sshd writes `Failed password for root from
   1.2.3.4`. A web `401` can mean "not logged in yet", an expired token or a real failed
   login, so it is ambiguous.
3. **It shows richer patterns:** invalid usernames (dictionary attacks), many IPs × few
   attempts (spraying), and **failures followed by a success** (compromise). Web 401 logs
   usually show none of these.
4. The same approach carries over to web 401s or Windows event 4625: only the grok
   patterns change. See the diagram.

**Data:** `generator/generate_logs.py` writes 24 hours of realistic auth logs for
`bastion-01`, `web-01` and `db-01` (about 3,600 lines). It covers:
- normal admin logins, sudo and sessions
- the odd password typo (benign failures)
- 6 internet scanners active all day
- **a brute-force spike**: 400 guesses in about 10 min, about 6 h ago
- **password spraying**: 12 IPs in the same 20 min window, about 14.5 h ago
- **a compromise**: 60 failures, then a successful login as `deploy` and a suspicious `wget`, about 2.8 h ago
- CRON and systemd-logind noise, which must be filtered out

The scenarios are fixed by `--seed`, but timestamps are relative to *now*, so the exact line counts differ a
little between runs. That's why the generator also writes `logs/ground_truth.json` with the exact expected
counts for *this* run, so the parsing can be **proven** correct every time.

---

## 2. Architecture

### 2.1 This lab (what runs on your machine)

| Container | Image | Purpose |
|---|---|---|
| `es01` | elasticsearch:8.19.14 | single-node cluster `auth-monitoring`, security ON, port 9200 |
| `setup` | (ES image, one-shot) | sets passwords; creates the ILM policy, index template, alert index, `logstash_writer` role and users |
| `kibana` | kibana:8.19.14 | UI + alerting engine, port 5601 |
| `logstash` | logstash:8.19.14 | Beats input :5044, pipeline `auth`, monitoring API :9600 |
| `filebeat` | filebeat:8.19.14 | tails `./logs/*/auth.log` and ships to Logstash |
| `kibana-setup` | (ES image, one-shot) | creates Kibana roles, imports the dashboard, creates connectors and the rule |

Start-up order is enforced with healthchecks: `es01 healthy → setup exits 0 → kibana + logstash →
filebeat` and `kibana healthy → kibana-setup`.

### 2.2 Production / multi-cluster design
See **`docs/architecture.png`** (source: `docs/architecture.drawio`) and the presenter script
`docs/diagram-talking-points.md`. In short:
- multiple sources at two sites (Filebeat, Winlogbeat, Elastic Agent, syslog)
- a Kafka buffer and a pool of Logstash nodes
- a primary cluster with hot/warm/frozen tiers, plus a DR cluster fed by cross-cluster replication
- a separate monitoring cluster
- Kibana with cross-cluster search, SSO, RBAC and alert actions
- four user roles

---

## 3. Design decisions (and why)

| Decision | Why |
|---|---|
| **Docker Compose, single node** | Reproducible with one command. One node is enough for a lab; production needs ≥ 3 master-eligible nodes. |
| **Version pinned to 8.19.14 for all components** | Elastic components must share a version. 8.19 is the last 8.x line, with stable, well-documented APIs. |
| **Security enabled** (users, roles) | Kibana alerting **requires** security (rules run with API keys), and it lets the lab show RBAC. |
| **No TLS on HTTP (lab only)** | Avoids certificate setup on a laptop. Production: TLS on HTTP and transport, with certificates from `elasticsearch-certutil` or a CA. |
| **Filebeat → Logstash** (not Filebeat → ES directly) | The assignment asks for Logstash parsing. It also matches real deployments, where Logstash centralises parsing, filtering and enrichment for many sources. |
| **Filebeat `filestream` with fingerprint file identity** | Inodes are unreliable on Docker Desktop bind mounts (Windows/macOS). The fingerprint is a hash of the first bytes of the file. |
| **ECS field names** (`source.ip`, `user.name`, `event.outcome`, …) | Elastic's standard schema: the same queries and dashboards work for SSH, Windows and web logs. |
| **Explicit index template** | `source.ip` as type `ip` (enables CIDR queries), `source.geo.location` as `geo_point` (maps), strings as `keyword` (aggregations). Without the template, dynamic mapping would guess wrong. |
| **Daily indices `auth-logs-YYYY.MM.dd` + ILM delete after 30 days** | Easy retention: deleting a whole index is cheap, deleting documents is not. The dashboard pattern `auth-logs-*` covers all days. |
| **Fingerprint `_id`** | The same line read twice (Filebeat restart, registry loss) overwrites the same document instead of duplicating it. **Tested: Logstash received 7,314 events and the index still held exactly 2,987.** |
| **Least-privilege writer** `logstash_internal` | Logstash can only create and write `auth-logs-*`. It does not use the `elastic` superuser. |
| **Elasticsearch query rule, grouped by `source.ip`** | One alert **per attacking IP** rather than one global alert. The full Query DSL lives in the rule, so it is explicit and testable (the same query runs in Dev Tools). An *Index threshold* rule with a KQL filter could do something similar; the ES query rule is the more general tool. |
| **Dashboard as code** (`kibana/build_dashboard.py`) | Reviewable, versioned and reproducible. The ndjson is imported automatically. |
| **Generated data with ground truth** | Lets me prove the counts match exactly, and controls the attack scenarios. |

---

## 4. Prerequisites

- **Docker Desktop** (Windows/macOS) or Docker Engine + Compose v2 (Linux). Give Docker **≥ 4 GB RAM** (about 3 GB is used).
- **Python 3.8+** (standard library only) for the generator and verification scripts.
- Free ports: **9200, 5601, 5044, 9600**.
- Linux hosts only: `sudo sysctl -w vm.max_map_count=262144` (Docker Desktop already handles this).

---

## 5. Run everything from scratch

```bash
# 0. Get the code
git clone <this repo> && cd elk-failed-login-monitor

# 1. Create your .env (demo passwords; change them for anything real)
cp .env.example .env                 # PowerShell: Copy-Item .env.example .env

# 2. Generate 24h of sample logs  -> logs/<host>/auth.log + logs/ground_truth.json
python generator/generate_logs.py

# 3. Start the stack (first run downloads about 2.5 GB of images)
docker compose up -d

# 4. Wait until it is ready (about 2-3 min): the two setup containers must show "Exited (0)"
docker compose ps -a
docker logs kibana-setup             # ends with "== Kibana setup complete =="

# 5. Prove the parsing is correct (compares Elasticsearch with ground_truth.json)
python scripts/verify.py             # expect: ALL CHECKS PASSED

# 6. Open the dashboard  (user: elastic, password: ELASTIC_PASSWORD from .env)
#    http://localhost:5601/app/dashboards#/view/ssh-failed-logins-dashboard

# 7. Trigger the alert with a live brute-force burst (60 failures in about 60 s)
python generator/generate_logs.py --live --attack-now --duration 30
#    Within 1-2 min: Stack Management > Rules > the rule shows an Active alert,
#    a document appears in failed-login-alerts, and the Kibana log shows the message:
docker logs kibana 2>&1 | grep "SSH BRUTE FORCE"     # PowerShell: | findstr "SSH BRUTE FORCE"

# Optional: run all Dev Tools queries from the command line
python scripts/run_queries.py
```

**Logins:** `elastic` (superuser), `analyst` (role `soc_analyst`), `viewer` (role `soc_viewer`).
The passwords are in `.env`.

**Reset to a clean state:** `docker compose down -v` deletes the containers **and** the data
volumes. Then run steps 2–5 again. Regenerating logs while the stack is running *adds* a
second dataset with new timestamps, so reset first if you want the counts to match again.

**Stop without losing data:** `docker compose stop` (start again with `docker compose start`).

---

## 6. How failed logins are identified

The pipeline is `logstash/pipeline/auth.conf`. Each step is commented in the file.

1. **Split the syslog header** with grok:
   `Dec  6 05:34:13 bastion-01 sshd[12555]: <message>` → time, `host.name`, `process.name`, `process.pid`, message.
2. **Filter out noise.** Only `sshd` and `sudo` lines are kept. CRON and systemd-logind lines are dropped
   (670 lines in the sample data, verified).
3. **Classify each sshd message** with regular expressions, most specific first, and extract `user.name`,
   `source.ip`, `source.port` and `ssh.auth_method`:

   | Log message | `event.action` | `event.outcome` | tag |
   |---|---|---|---|
   | `Failed password for [invalid user] X from IP port N ssh2` (also `publickey`) | `ssh_login_failed` | `failure` | **`failed_login`** |
   | `Accepted password/publickey for X from IP …` | `ssh_login_success` | `success` | `successful_login` |
   | `Invalid user X from IP port N` | `ssh_invalid_user` | `unknown` | |
   | `error: maximum authentication attempts exceeded …` | `ssh_max_auth_attempts_exceeded` | `unknown` | `max_auth_exceeded` |
   | `Connection closed by … [preauth]`, `Disconnecting … Too many authentication failures`, PAM lines, sessions, `sudo` | various | | |

4. **Rule: one failed login = one `Failed password|publickey` line.** OpenSSH writes 2–4 lines for a
   single attempt (`Invalid user`, a PAM line, `Failed password`, `Connection closed`). Counting all of
   them would inflate the numbers. Those context lines are still parsed and searchable, but only
   `Failed …` lines get the tag `failed_login`. The dashboard and the alert both count `tags:failed_login`.
5. **Time:** the `date` filter sets `@timestamp` from the log line (UTC), not from when Logstash read it.
   Without this, all 24 h of history would appear at the moment of ingest.
6. **Enrichment:** `cidr` marks RFC1918 addresses as `source.ip_type: internal`. External IPs get
   **GeoIP** (country, city, location) and **ASN** (the hosting network, e.g. "Chinanet").
7. **Fingerprint** the line, file path and offset to create the document `_id`, which makes ingest idempotent.

**Verification result** on one sample run (another run gives slightly different numbers, always matching its own ground truth; a fresh clone gave 2,952 / 808, also all PASS):

| Check | Elasticsearch | Ground truth |
|---|---|---|
| documents stored | 2,987 | 2,987 (3,657 lines − 670 noise) |
| failed logins | 816 | 816 |
| per-IP failure counts | 23 IPs, all equal | 23 IPs |
| grok parse failures | 0 | 0 |
| GeoIP failures | 0 | 0 |

---

## 7. Alert logic

Defined in `kibana/rule.json` and created automatically. The manual steps are in `docs/manual-kibana-steps.md`, section D.

| Setting | Value | Reason |
|---|---|---|
| Rule type | **Elasticsearch query** (`.es-query`) | Explicit Query DSL filter + group-by-field; free on Basic license. |
| Index / time field | `auth-logs-*` / `@timestamp` | |
| Query | `{"bool":{"filter":[{"term":{"tags":"failed_login"}}]}}` | Count only real failed logins. |
| Condition | **count > 20** | |
| Grouped by | **top 10 `source.ip`** | One alert per attacking IP. The alert ID **is** the IP. |
| Time window | **last 5 minutes** | |
| Check every | **1 minute** | Detection delay of about 1–2 minutes. |
| Actions | **Server log** (Kibana log, level warn) + **Index** (`failed-login-alerts`) | Free on the Basic license. In production: email, Slack or PagerDuty. |
| Notify | **on status change** | Notifies once when an IP starts alerting, not every minute while it stays active. |

**Why 20 in 5 minutes?** A human who mistypes a password fails 1–3 times. The legitimate users
in the data never exceed 1 failure. Bots try several passwords per second.
- 20 in 5 min (4 per minute) is far above human behaviour and well below the attack rates seen (200 per 5 min).
- The spike chart shows the threshold as a dashed line, so you can see it is crossed only by attacks.
- In the sample data the slow scanners (about 2–6 attempts per burst) **do not** trigger the rule. That is deliberate,
  because they are internet background noise.
- The trade-off is that slow, low-volume attacks such as **password spraying** slip under a per-IP
  threshold. Dev Tools query #6 detects spraying by counting distinct IPs per 15 minutes, and could become a second rule.

**Tested:** `--live --attack-now` sent 60 failures from `194.26.29.113`. The rule became *active* within
about 1 minute, wrote `{"source_ip":"194.26.29.113","failed_count":"60",...}` to `failed-login-alerts`, and logged
`SSH BRUTE FORCE ALERT - source IP 194.26.29.113: 60 failed logins in the last 5 minutes`.

---

## 8. The dashboard

**SSH Failed Login Monitoring** (default: last 24 hours, auto-refresh every 1 minute):

| Panel | Answers |
|---|---|
| KPI: Total failed logins | "total failed logins in the last 24 hours" |
| KPI: Unique source IPs, usernames targeted | scale of the attack surface |
| KPI: Successful logins from external IPs | **should be 0**. 1 means investigate (here: the compromise) |
| Failed logins over time (stacked by host) | "failed logins over time", plus *which server* is targeted |
| Spike detection: per 5 min vs threshold 20 | "unusual spikes", the same unit as the alert |
| Top 10 source IPs (country, ASN, users tried, first/last seen) | "top source IPs generating failures" |
| Top targeted usernames | dictionary attacks (`admin`, `oracle`, `ubnt` …) vs. targeted (`root`, `deploy`) |
| Failed logins by country | geographic pattern |
| Successful logins from external IPs | **failures followed by a success = likely compromise** |
| Alert history | what the rule has fired on |

Note: the KPI counts use a *sliding* "last 24 hours" window, so a few hours after generating the data,
the oldest events fall out of the window and the total drops slightly (e.g. 810 instead of 816).
`scripts/verify.py` checks the exact totals instead.

---

## 9. Useful Elasticsearch queries
`queries/dev-tools-queries.txt` holds 11 queries to paste into **Kibana → Dev Tools**:
- count and histogram
- top IPs with sub-aggregations
- brute-force windows (`date_histogram` + `max_bucket` + `bucket_selector`)
- **success-after-failure** (filter aggs + `bucket_selector`)
- password spraying (`cardinality` per 15 min)
- invalid usernames
- what the attacker did after logging in (sudo)
- parse-quality check
- ES|QL
- mapping check

---

## 10. Troubleshooting

| Symptom | Fix |
|---|---|
| `setup` exits non-zero | `docker logs setup`. It prints the failing API call and the response. Often `.env` is missing: run `cp .env.example .env`. |
| `bash: $'\r': command not found` in setup | The scripts got Windows line endings. `.gitattributes` forces LF. Re-clone, or run `git add --renormalize . && git checkout -- .` |
| `es01` keeps restarting / exits 137 | Not enough memory: give Docker ≥ 4 GB, or lower `ES_JAVA_OPTS` in `.env`. |
| Linux: `max virtual memory areas vm.max_map_count [65530] is too low` | `sudo sysctl -w vm.max_map_count=262144` |
| Kibana "Kibana server is not ready yet" | Normal for 1–2 minutes on first start. `docker logs kibana`. |
| Kibana cannot log in to ES (`kibana_system` auth error) | `setup` did not finish: `docker compose up setup` and check its log. |
| Dashboard shows "No results" | Check the time picker (**Last 24 hours**). Data older than 24 h falls out: regenerate (`docker compose down -v` first for clean counts). |
| Count is 0 / not growing | `docker logs filebeat` (look for "Harvester started") and `curl localhost:9600/_node/stats/pipelines/auth` (events in/out). |
| `_grokparsefailure` documents | Discover → `tags:_grokparsefailure` shows the raw `event.original` line that didn't match. |
| Alert never fires | The live attack must be **recent** (the last 5 minutes). Run `--live --attack-now` again. The rule's page shows the last run and any error. |
| `verify.py` count mismatch | You regenerated logs without resetting. Run `docker compose down -v` and start again. |
| Port already in use | Another ELK or app is on 9200/5601. Stop it, or change the left side of `ports:` in the compose file. |

---

## 11. Repository layout
```
docker-compose.yml          the whole stack
.env.example                versions, passwords, heap sizes (copy to .env)
setup/setup.sh              ES bootstrap: passwords, ILM, template, alert index, roles, users
setup/kibana-setup.sh       Kibana bootstrap: roles, dashboard import, connectors, rule
setup/*.json, setup/roles/  ILM policy, index template, alert index mapping, role definitions
logstash/pipeline/auth.conf THE parsing pipeline
logstash/config/            logstash.yml, pipelines.yml
filebeat/filebeat.yml       shipper config
generator/generate_logs.py  sample data + ground truth + live attack mode
kibana/build_dashboard.py   dashboard as code -> failed-logins-dashboard.ndjson
kibana/rule.json, kibana/connectors/   alert rule and connectors
queries/dev-tools-queries.txt          Elasticsearch queries
scripts/verify.py, scripts/run_queries.py
docs/                       diagram (.drawio + .png), talking points, manual steps, screenshots
```

---

## 12. Questions an interviewer might ask, with answers

**1. Walk me through what happens to one log line.**
sshd writes `Failed password for root from 185.220.101.47 …` to `auth.log`. Filebeat notices the new line
and sends it to Logstash on port 5044. Logstash groks the header and the message, sees "Failed password",
tags it `failed_login` and sets `event.outcome: failure`. It sets `@timestamp` from the line, adds GeoIP and
ASN for the IP, computes a fingerprint ID, and indexes the event into `auth-logs-2026.12.06`. Kibana's
dashboard queries `tags:failed_login`. Every minute the alert rule counts those per IP over the last 5 minutes.

**2. Why Logstash and not just Filebeat's system module or an ingest pipeline?**
Both work. Filebeat modules use Elasticsearch ingest pipelines. Logstash was required here, and it adds:
- many inputs (Beats, syslog, Kafka)
- conditional routing and dropping noise before it is stored
- enrichment
- persistent queues

The trade-off is that Logstash is another JVM service to run.

**3. What is grok, and what happens when it doesn't match?**
Grok is named regular expressions (`%{IP:source.ip}`) that turn text into fields. On no match it adds the
tag `_grokparsefailure` and keeps the event. I check that this count is 0 in `verify.py`, and can find bad
lines in Discover by `event.original`.

**4. Why not count every line containing "fail" or "invalid"?**
One attempt produces several lines (Invalid user + PAM + Failed password + Connection closed). I count
exactly one line per attempt, the `Failed password|publickey` line, so the numbers mean "attempts". I proved
it matches the generator's ground truth: 816 = 816.

**5. Why did you set `@timestamp` with the date filter?**
Otherwise `@timestamp` would be the ingest time. A day of history would all appear at the same moment,
and the over-time chart and alert windows would be wrong. Syslog timestamps have no year and no timezone,
so I specify both formats (single- and double-digit days) and `UTC`.

**6. Why an index template? Elasticsearch maps fields automatically.**
Dynamic mapping would make `source.ip` a text/keyword pair, so CIDR queries such as `source.ip: "10.0.0.0/8"`
would not work. It would also not create a `geo_point`, so maps would not work. Explicit mappings also
prevent a "mapping explosion" and save space.

**7. How do you avoid duplicates if Filebeat re-sends data?**
Logstash builds the document `_id` from a SHA-256 of the line, file path and file offset. A re-sent line
gets the same `_id` and overwrites itself. I tested this by deleting Filebeat's registry: 7,314 events were
re-sent and the index stayed at 2,987 documents.

**8. Explain your alert threshold. How would you tune it?**
More than 20 failures from one IP in 5 minutes, checked every minute, grouped by IP. Humans fail 1–3
times. Bots fail hundreds of times. To tune it I would look at the history (the spike chart, or Dev Tools
query #4) to see legitimate peaks, and allow-list known scanners or internal IPs. Next I would add a
"success after failures" rule and a password-spraying rule (distinct IPs per window), because a per-IP
threshold misses those.

**9. Why group by source IP?**
Grouping produces one alert per attacker, with the IP as the alert ID. The responder knows exactly what to
block. With "notify on status change" they get one notification per new attacker instead of one per minute.

**10. What would cause false positives or false negatives?**
- **False positives:** a misconfigured automation script retrying a wrong password, or a NAT/VPN gateway
  where many users share one IP.
- **False negatives:** slow attacks under the threshold, distributed spraying, attackers rotating IPs, and
  logs that arrive late.

Mitigations: allow-lists, per-user thresholds, distinct-IP rules, and Elastic ML anomaly detection (paid license).

**11. How would you scale this to many servers and teams?**
See the diagram:
- an agent on every host (Filebeat or Elastic Agent with Fleet)
- Kafka as a buffer, and several Logstash nodes
- a multi-node cluster: 3 masters, hot/warm/frozen data tiers, replicas
- ILM for retention
- CCR to a DR cluster and cross-cluster search for one view
- Spaces and RBAC per team, and SSO

**12. How is the stack secured? What would you change for production?**
In the lab:
- security is on, with separate users per role
- Logstash writes with a least-privilege user (only `auth-logs-*`)
- Kibana uses `kibana_system`
- saved objects are encrypted with a key

For production I would add:
- TLS on HTTP and transport
- secrets in a vault or keystore, not `.env`
- API keys for Logstash instead of a password
- SSO
- audit logging
- network isolation

**13. What is the difference between a role and a user here?**
A role is a set of privileges: index privileges (read `auth-logs-*`) plus Kibana feature privileges
(Dashboard read). Users are assigned roles. I tested it: `viewer` can open the dashboard but gets HTTP 403
on the alerting API. `analyst` can see rules. Neither can delete an index.

**14. A dashboard panel shows "no data". How do you debug it?**
Work from the end of the pipeline backwards:
1. Kibana: time picker, data view, query.
2. Elasticsearch: `GET auth-logs-*/_count`.
3. Logstash: `curl :9600/_node/stats/pipelines/auth`, events in vs out, plus its logs.
4. Filebeat: its logs and registry.
5. The source file itself.

**15. What is the difference between a shard and a replica, and why 0 replicas here?**
A primary shard holds a slice of the data. A replica is a copy of it on another node, for failover and
search throughput. With one node a replica can never be placed (it would stay unassigned and turn the
cluster yellow), so the template sets 0. Production uses at least 1.

**16. What is ILM and how do you use it?**
Index Lifecycle Management moves or deletes indices by age. Mine deletes `auth-logs-*` indices after
30 days. Production would roll over hot → warm → frozen → delete.

**17. What "unusual patterns" does your dashboard show?**
- the brute-force **spike** (400 attempts in 10 minutes on bastion-01)
- **password spraying** (12 IPs in the same 20 minutes, each under the threshold)
- **dictionary usernames** (`admin`, `oracle`, `ubnt`)
- most importantly, an **external IP that failed 60 times then logged in as `deploy`** and ran `wget` with sudo,
  which shows in the "Successful logins from external IPs" panel and Dev Tools query #5

**18. KQL vs Query DSL vs ES|QL?**
- KQL is the simple search-bar language (`tags:failed_login and source.ip_type:external`).
- Query DSL is the full JSON API (used by the alert rule and aggregations).
- ES|QL is Elastic's newer piped language (`FROM … | WHERE … | STATS … BY`).

Query #10 shows ES|QL. One subtlety: in ES|QL, `==` on a multi-valued field such as `tags` returns null.
I hit exactly this, so that query filters on the single-valued `event.action` instead.

**19. What did you find hard / what went wrong?**
Real issues I hit and fixed:
- Kibana import failed until saved objects carried current migration versions.
- Connectors and rules need UUID IDs because they store encrypted secrets.
- `{{context.group}}` was empty in alert messages, so I switched to `{{alert.id}}`.
- An extra GeoIP-ASN failure tag made `tags` multi-valued and silently hid events from ES|QL.
- On Windows, line endings break shell scripts (solved with `.gitattributes`).

**20. Is the data real?**
No. It is synthetic, generated by my script so I could control the attack scenarios and prove the counts.
The attacker IPs are real public ranges, so GeoIP works. They were chosen as examples, not because those
networks attacked anything. The pipeline is written for real Ubuntu/Debian `auth.log` format, so I could
point Filebeat at a real `/var/log/auth.log` without changes.

---

## 13. Screenshots

Full dashboard (also as PDF: [`03-dashboard-full.pdf`](docs/screenshots/03-dashboard-full.pdf)):

![Full dashboard](docs/screenshots/03-dashboard-full.png)

| | |
|---|---|
| **Stack running** (`docker compose ps -a`)<br>![](docs/screenshots/01-docker-stack.png) | **Parsing verified** (`scripts/verify.py`)<br>![](docs/screenshots/02-verify-script.png) |
| **Failed logins over time**: the brute-force spike<br>![](docs/screenshots/04-failed-logins-over-time.png) | **Total failed logins (24h) + top source IPs**<br>![](docs/screenshots/05-total-24h-and-top-ips.png) |
| **Spikes vs. alert threshold (20 per 5 min)**<br>![](docs/screenshots/06-spike-vs-threshold.png) | **Unusual pattern**: success after failures (compromise)<br>![](docs/screenshots/07-compromise.png) |
| **Parsed documents in Discover** (`tags:failed_login`)<br>![](docs/screenshots/08-discover-failed-logins.png) | **Alert rule definition**<br>![](docs/screenshots/09-alert-rule-definition.png) |
| **Alert rule schedule and actions**<br>![](docs/screenshots/09b-alert-rule-schedule-and-actions.png) | **Alert fired** for the live attacker<br>![](docs/screenshots/10-alert-fired.png) |
| **Alert history** written by the Index connector<br>![](docs/screenshots/11-alert-history-panel.png) | **Connectors** (Server log + Index)<br>![](docs/screenshots/12-connectors.png) |
| **Elasticsearch query in Dev Tools**<br>![](docs/screenshots/13-dev-tools-query.png) | **Multi-cluster architecture**<br>![](docs/architecture.png) |
