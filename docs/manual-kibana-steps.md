# Manual Kibana steps (fallback)

`docker compose up -d` normally creates everything automatically through `setup/kibana-setup.sh`.
Use this guide if the automatic import fails, or if you want to show in an interview
that you can build it by hand. Menu names match Kibana **8.19**.

Log in at <http://localhost:5601> as `elastic` (password from `.env`).

---

## A. Import the ready-made dashboard (fastest fallback)
1. ☰ menu → **Stack Management** → **Saved objects** → **Import**.
2. Select `kibana/failed-logins-dashboard.ndjson`, tick **Overwrite**, then click **Import** → **Done**.
3. ☰ → **Dashboards** → **SSH Failed Login Monitoring**.

---

## B. Build it by hand

### B1. Data view
1. ☰ → **Stack Management** → **Data Views** → **Create data view**.
2. Name `SSH auth logs`, Index pattern `auth-logs-*`, Timestamp field `@timestamp` → **Save data view to Kibana**.
3. Repeat for the alert history: Name `Failed-login alert history`, pattern `failed-login-alerts`, timestamp `@timestamp`.

### B2. Check the data in Discover
1. ☰ → **Discover**, choose the data view **SSH auth logs**, time picker **Last 24 hours**.
2. In the query bar type `tags:failed_login` and press Enter. This shows only failed logins.
3. Click the fields `host.name`, `source.ip`, `user.name`, `event.action` in the sidebar to add them as columns.

### B3. Create the dashboard
☰ → **Dashboards** → **Create dashboard**. For each panel below: **Create visualization**
(this opens Lens), build it, then **Save and return**.

| # | Panel | How to build it in Lens |
|---|---|---|
| 1 | **Total failed logins** | Type **Metric**. Query bar: `tags:failed_login`. Primary metric: **Count of records**, name it "Failed logins". |
| 2 | **Unique source IPs** | Metric, query `tags:failed_login`, **Unique count** of `source.ip`. |
| 3 | **Usernames targeted** | Metric, query `tags:failed_login`, **Unique count** of `user.name`. |
| 4 | **Successful logins from external IPs** | Metric, query `event.outcome:success and source.ip_type:external`, Count. |
| 5 | **Failed logins over time** | Type **Bar vertical stacked**. Query `tags:failed_login`. Horizontal axis: `@timestamp` (Date histogram, auto). Vertical axis: Count. **Breakdown**: `host.name`, top 5. |
| 6 | **Spike detection (per 5 min)** | Type **Line**. Query `tags:failed_login`. Horizontal axis: `@timestamp`, interval **5 minutes** (customize time interval). Vertical axis: Count. Then **Add layer → Reference lines**, static value **20**, label "Alert threshold", red dashed line. |
| 7 | **Top 10 source IPs** | Type **Table**. Query `tags:failed_login`. Rows: `source.ip` (Top 10 values, ranked by Count). Metrics: Count, **Last value** of `source.geo.country_name`, Last value of `source.as.organization.name`, Unique count of `user.name`, **Minimum** of `@timestamp` ("First seen"), **Maximum** of `@timestamp` ("Last seen"). |
| 8 | **Top targeted usernames** | Type **Bar horizontal**. Query `tags:failed_login`. Vertical axis: `user.name` top 12. Horizontal axis: Count. |
| 9 | **Failed logins by country** | Bar horizontal, `source.geo.country_name` top 10, Count. |
| 10 | **Successful logins from external IPs** | Table, query `event.outcome:success and source.ip_type:external`. Rows: `source.ip`, `user.name`, `host.name`. Metrics: Count, Maximum `@timestamp`. |
| 11 | **Alert history** | Table on data view **Failed-login alert history**. Rows: `source_ip`. Metrics: Maximum `failed_count`, Count, Maximum `@timestamp`. |

Finally: time picker **Last 24 hours** → **Save** → title `SSH Failed Login Monitoring`,
switch on **Store time with dashboard** → **Save**. Optionally set auto-refresh to 1 minute
(calendar icon → Refresh every 1 minute).

---

## C. Create the connectors
☰ → **Stack Management** → **Connectors** → **Create connector**:

1. **Server log**: name `Kibana server log (SSH alerts)` → **Save**.
2. **Index**: name `Write SSH alerts to failed-login-alerts index`, Index `failed-login-alerts`,
   turn on **Refresh index**, **Define time field for each document** = `@timestamp` → **Save**.

## D. Create the alert rule
☰ → **Stack Management** → **Rules** → **Create rule** → choose **Elasticsearch query**.

| Setting | Value |
|---|---|
| Name | `SSH brute force: more than 20 failed logins from one IP in 5 minutes` |
| Tags | `ssh`, `brute-force`, `T1110` |
| Query type | **Query DSL** |
| Indices | `auth-logs-*` |
| Time field | `@timestamp` |
| Elasticsearch query | `{"query":{"bool":{"filter":[{"term":{"tags":"failed_login"}}]}}}` |
| WHEN | `count()` |
| OVER / grouped | **top 10** of `source.ip` |
| IS ABOVE | `20` |
| FOR THE LAST | `5 minutes` |
| Check every | `1 minute` |

Before saving, click **Test query**: it should return matches.

**Actions** (add both, each with **Run when: Query matched**, **On status changes**):
- Server log: Level `Warning`, Message
  `SSH BRUTE FORCE ALERT - source IP {{alert.id}}: {{context.value}} failed logins in the last 5 minutes (threshold > 20). Rule: {{rule.name}}`
- Index: Document to index
  ```json
  {"rule_name":"{{rule.name}}","rule_id":"{{rule.id}}","alert_id":"{{alert.id}}",
   "source_ip":"{{alert.id}}","failed_count":"{{context.value}}","threshold":20,
   "window":"5m","message":"{{context.conditions}}"}
  ```
  (With **Group by top N**, `{{alert.id}}` holds the grouped value, which here is the source IP.)

**Save**.

## E. Fire the alert
```bash
python generator/generate_logs.py --live --attack-now
```
Within 1–2 minutes the rule shows **Active**: Stack Management → Rules → click the rule → **Alerts** tab.

## F. Users and roles (optional, by hand)
☰ → **Stack Management** → **Roles** → **Create role**:
- `soc_analyst`: index privileges `read`, `view_index_metadata` on `auth-logs-*` and `failed-login-alerts`.
  Kibana privileges in the Default space: **Customize** → Discover, Dashboard, Visualize Library = All;
  Management → Rules (Stack Rules) = All, Actions and Connectors = Read; Maps and Dev Tools = Read.
- `soc_viewer`: index privilege `read` on both indices; Kibana → Customize → Dashboard = Read only.

Then **Users** → **Create user** `analyst` (role soc_analyst) and `viewer` (role soc_viewer).
