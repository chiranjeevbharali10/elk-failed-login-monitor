# Presenting the multi-cluster architecture diagram

Files: `docs/architecture.png` (to show) and `docs/architecture.drawio`, which you can edit in
<https://app.diagrams.net> (File → Open from → Device) or the draw.io desktop app / VS Code extension.

Aim for about 3 minutes. Read the diagram **left to right**, the same way the data flows.

---

## 1. Opening (15 s)
> "My assignment runs on one laptop, but I designed it as a scaled-down version of a real
> setup. This diagram shows the same flow at company scale: many log sources, buffered
> ingest, several Elasticsearch clusters, and Kibana for different teams with different
> permissions. The grey box at the bottom maps my lab onto it."

## 2. Log sources: two sites (40 s)
- "On the left are **two sites**: an on-prem data center and a cloud region."
- "Each kind of system has its own shipper. **Filebeat** reads Linux `auth.log` and web
  server logs. **Winlogbeat** reads Windows event 4625, the Windows 'logon failure' event.
  **Elastic Agent**, managed centrally by **Fleet Server**, covers cloud VMs and audit logs
  such as CloudTrail and Entra ID sign-ins. Network devices send syslog directly."
- "The detection idea is the same everywhere: SSH, a web 401, Windows 4625 and VPN failures
  are all 'failed authentication'. I normalise them to the same ECS fields, so one dashboard
  and one rule cover all of them."

## 3. Ingest tier (40 s)
- "Shippers write to **Kafka** first. A brute-force attack is a traffic spike, so Kafka
  absorbs it. If Elasticsearch is down for maintenance, nothing is lost, because Logstash
  catches up from Kafka."
- "A **pool of Logstash nodes** runs the same pipeline as my lab: grok, drop noise, tag
  `failed_login`, fix the timestamp, GeoIP, and a fingerprint ID. The fingerprint means a
  replayed message never creates a duplicate. To add capacity you add a node. Persistent
  queues protect events if a node restarts."

## 4. Elasticsearch: why several clusters (50 s)
- "**Cluster A** is the primary. It has **3 dedicated master nodes**, so it keeps a quorum
  if one master dies. Data moves through **hot → warm → frozen** tiers with ILM. Recent
  data, which analysts search most, stays on fast SSDs. Old data becomes cheap
  searchable snapshots and is eventually deleted."
- "Every shard has a **replica**, so losing a data node loses no data."
- "**Cluster B** is in the second site. It receives Cluster A's indices through
  **cross-cluster replication** and also indexes Site B's own logs. If Site A goes down,
  the SOC keeps working."
- "The **monitoring cluster** is separate on purpose. If production has problems, the
  data you need to debug them must not live inside production."
- "**Snapshots** go to S3 or NFS every night, for backup and for the frozen tier."

## 5. Access and alerting (30 s)
- "Kibana runs as 2+ instances behind a load balancer with TLS. It uses **cross-cluster
  search**, so one dashboard queries both clusters (`clusterA:auth-logs-*,clusterB:auth-logs-*`)."
- "Users log in with **SSO** (SAML or OIDC). **RBAC roles** and **Spaces** decide what each
  person can see and do, and audit logging records who did what."
- "Alert rules run every minute. My example rule fires when one IP has more than 20
  failures in 5 minutes. Notifications go to email/Slack, PagerDuty, an index for alert
  history, or a webhook into a SOAR or ticketing tool."

## 6. Users and roles (20 s)
- "There are four kinds of users. **SOC analysts** read dashboards, investigate in Discover
  and acknowledge alerts. **Detection engineers** change rules and pipelines. **Platform
  admins** run the clusters. **Managers and auditors** get read-only dashboards."
- "Two of these roles are real in my lab: `soc_analyst` and `soc_viewer`, with the users
  `analyst` and `viewer`. You can log in as `viewer` and see that it can only open dashboards."

## 7. Close: map to the lab (15 s)
> "My lab is the same flow at small scale: three servers' logs, one Filebeat, one Logstash,
> a one-node cluster and one Kibana. Going to production means adding the pieces in this
> diagram. The pipeline, mappings, dashboard and rule stay the same."

---

### Likely follow-up questions about the diagram
| Question | Short answer |
|---|---|
| Why Kafka if Beats already retries? | Beats only buffer a little, on each host. Kafka gives hours of central buffering, replay, and lets other consumers (for example a SIEM) read the same stream. |
| Why 3 master nodes, not 2? | Elections need a majority. With 2 masters, losing one leaves no majority. With 3, one can fail and the cluster still has a quorum. |
| CCR vs. CCS? | CCR **copies** indices to another cluster, for DR and locality. CCS **queries** remote clusters without copying, for one unified view. |
| Why a separate monitoring cluster? | If the production cluster is unhealthy, its own monitoring data may be unavailable exactly when you need it. |
| What changes for Windows or web logs? | Only the shipper and the grok/ingest rules. Everything maps to `event.outcome: failure` + `event.category: authentication` + `source.ip`, so the dashboard and rule work unchanged. |
| Licensing? | Everything in my lab runs on the free Basic license. CCR, SAML SSO and ML anomaly detection need a paid (Platinum/Enterprise) license. Say so honestly. |
