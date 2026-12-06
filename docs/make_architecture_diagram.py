# Generates docs/architecture.drawio (then export to PNG with draw.io: File > Export as > PNG,
# or: docker run --rm --shm-size=1g -v "$PWD/docs:/data" -w /data rlespinasse/drawio-desktop-headless -x -f png -s 1.5 -b 20 -o architecture.png architecture.drawio)
# Usage: python docs/make_architecture_diagram.py docs/architecture.drawio
import sys
from xml.sax.saxutils import escape

cells = []
_id = [10]


def nid():
    _id[0] += 1
    return f"c{_id[0]}"


C = {  # fill, stroke
    "src": ("#dae8fc", "#6c8ebf"), "ing": ("#ffe6cc", "#d79b00"), "es": ("#d5e8d4", "#82b366"),
    "kb": ("#e1d5e7", "#9673a6"), "usr": ("#fff2cc", "#d6b656"), "alr": ("#f8cecc", "#b85450"),
    "grey": ("#f5f5f5", "#666666"), "white": ("#ffffff", "#999999"),
}


def box(text, x, y, w, h, kind="src", bold_first=True, font=12, extra=""):
    i = nid()
    fill, stroke = C[kind]
    lines = text.split("\n")
    html = (f"<b>{escape(lines[0])}</b>" if bold_first else escape(lines[0])) + \
        "".join("<br>" + escape(l) for l in lines[1:])
    style = (f"rounded=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};"
             f"fontSize={font};arcSize=8;{extra}")
    cells.append(f'<mxCell id="{i}" value="{escape(html, {chr(34): "&quot;"})}" style="{style}" vertex="1" parent="1">'
                 f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
    return i


def group(title, x, y, w, h, kind, font=14):
    i = nid()
    fill, stroke = C[kind]
    style = (f"swimlane;whiteSpace=wrap;html=1;rounded=1;arcSize=3;startSize=30;fillColor={fill};"
             f"strokeColor={stroke};swimlaneFillColor=#FFFFFF;fontSize={font};fontStyle=1;dashed=0;")
    cells.append(f'<mxCell id="{i}" value="{escape(title)}" style="{style}" vertex="1" parent="1">'
                 f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
    return i


def text(t, x, y, w, h, font=12, align="left", extra=""):
    i = nid()
    html = "<br>".join(escape(l) for l in t.split("\n"))
    style = f"text;html=1;whiteSpace=wrap;align={align};verticalAlign=top;fontSize={font};{extra}"
    cells.append(f'<mxCell id="{i}" value="{escape(html, {chr(34): "&quot;"})}" style="{style}" vertex="1" parent="1">'
                 f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
    return i


def actor(label, x, y, role):
    i = nid()
    style = ("shape=umlActor;html=1;outlineConnect=0;fillColor=#fff2cc;strokeColor=#d6b656;")
    cells.append(f'<mxCell id="{i}" value="" style="{style}" vertex="1" parent="1">'
                 f'<mxGeometry x="{x}" y="{y}" width="34" height="62" as="geometry"/></mxCell>')
    text(label + chr(10) + role, x - 88, y + 68, 210, 90, 12, "center", extra="fontStyle=0;")
    return i


def edge(s, t, label="", dashed=False, color="#333333", extra=""):
    i = nid()
    style = (f"edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;html=1;strokeWidth=2;"
             f"strokeColor={color};fontSize=11;labelBackgroundColor=#ffffff;endArrow=block;endFill=1;"
             f"{'dashed=1;' if dashed else ''}{extra}")
    cells.append(f'<mxCell id="{i}" value="{escape(label)}" style="{style}" edge="1" parent="1" source="{s}" target="{t}">'
                 f'<mxGeometry relative="1" as="geometry"/></mxCell>')
    return i


# ------------------------------------------------------------------ title ---
text("Multi-cluster ELK architecture: authentication monitoring (failed logins)", 20, 8, 1200, 30, 22,
     extra="fontStyle=1;")
text("Many log sources -> buffered ingest -> multiple Elasticsearch clusters -> Kibana for multiple users and roles",
     20, 38, 1200, 22, 13, extra="fontColor=#555555;")

# ---------------------------------------------------------------- sources ---
gA = group("Site A: on-prem data center", 20, 70, 330, 470, "src")
s1 = box("Linux servers (bastion, web, db)\n/var/log/auth.log (sshd)\nshipper: Filebeat", 40, 110, 290, 80)
s2 = box("Web servers (nginx / Apache)\naccess.log: HTTP 401 / 403\nshipper: Filebeat", 40, 205, 290, 80)
s3 = box("Windows servers / Active Directory\nEvent ID 4625 (logon failure)\nshipper: Winlogbeat", 40, 300, 290, 80)
s4 = box("Firewall / VPN gateway\nsyslog: failed VPN logins\n-> Logstash syslog input", 40, 395, 290, 80)
text("Every host ships its own logs (push model).", 40, 485, 290, 40, 11, extra="fontColor=#555555;")

gB = group("Site B: cloud region", 20, 570, 330, 370, "src")
s5 = box("Cloud VMs (Linux)\nshipper: Elastic Agent (Fleet-managed)", 40, 610, 290, 70)
s6 = box("Kubernetes clusters\nshipper: Filebeat DaemonSet", 40, 695, 290, 70)
s7 = box("Cloud identity / audit logs\nCloudTrail, Entra ID sign-ins\nshipper: Elastic Agent integrations", 40, 780, 290, 80)
text("Sources stay the same if a site is added: only agents are deployed.", 40, 870, 290, 50, 11,
     extra="fontColor=#555555;")

# ----------------------------------------------------------------- ingest ---
group("Ingest tier (scaled out per site)", 410, 70, 300, 870, "ing")
kafka = box("Kafka buffer (3 brokers)\ntopic: auth-logs\nabsorbs attack spikes,\nreplay if Elasticsearch is down", 430, 115, 260, 95, "ing")
lpool = group("Logstash pool (persistent queues)", 430, 270, 260, 260, "ing", font=12)
box("Logstash node 1", 455, 315, 210, 45, "white", bold_first=False)
box("Logstash node 2", 455, 375, 210, 45, "white", bold_first=False)
box("Logstash node 3", 455, 435, 210, 45, "white", bold_first=False)
text("same pipeline on every node", 455, 490, 210, 30, 11, "center", extra="fontColor=#555555;")
text("Pipeline (auth.conf):\n1. grok the syslog header\n2. drop noise (CRON, etc.)\n3. classify sshd / sudo / 4625\n4. tag failed_login\n5. date -> @timestamp (UTC)\n6. cidr + GeoIP / ASN\n7. fingerprint -> _id (no dupes)\nOutput: TLS + API key, least privilege",
     435, 545, 260, 190, 12)
fleet = box("Fleet Server\ncentral policy for Elastic Agents", 430, 780, 260, 70, "ing")

# ------------------------------------------------------------- clusters -----
group("Elasticsearch: multiple clusters", 760, 70, 520, 870, "es")
cA = group("Cluster A: primary (Site A)", 780, 110, 480, 330, "es", font=12)
for k, xx in enumerate((800, 950, 1100)):
    box(f"Master {k + 1}\n(dedicated)", xx, 155, 140, 45, "white", font=11)
box("Hot node 1\nSSD, ingest", 800, 215, 140, 45, "white", font=11)
box("Hot node 2\nSSD, ingest", 950, 215, 140, 45, "white", font=11)
box("Coordinating /\ningest node", 1100, 215, 140, 45, "white", font=11)
box("Warm node 1\nHDD", 800, 275, 140, 45, "white", font=11)
box("Warm node 2\nHDD", 950, 275, 140, 45, "white", font=11)
box("Frozen tier\nsearchable snapshots", 1100, 275, 140, 45, "white", font=11)
text("auth-logs-*: 1 primary + 1 replica per shard\nILM: hot 7d -> warm 30d -> frozen 90d -> delete 365d", 800, 330, 440, 45, 11)
text("A node can fail without losing data (replicas).", 800, 375, 440, 30, 11, extra="fontColor=#555555;")

cB = group("Cluster B: DR / regional (Site B)", 780, 490, 480, 220, "es", font=12)
for k, xx in enumerate((800, 950, 1100)):
    box(f"Master {k + 1}", xx, 535, 140, 35, "white", font=11)
for k, xx in enumerate((800, 950, 1100)):
    box(f"Data node {k + 1}", xx, 585, 140, 35, "white", font=11)
text("Follower indices of Cluster A (CCR) + Site B's own cloud logs.\nIf Site A goes down, analysts keep working here.", 800, 630, 440, 60, 11)

mon = box("Monitoring cluster\nStack Monitoring for all clusters\n(kept separate on purpose)", 780, 760, 230, 85, "es")
snap = box("Snapshot repository\nS3 / NFS, nightly SLM snapshots\n(backup + frozen tier)", 1030, 760, 230, 85, "grey")

# ----------------------------------------------------------------- kibana ---
group("Access and alerting", 1340, 70, 300, 870, "kb")
lb = box("Load balancer + TLS (HTTPS 443)", 1360, 110, 260, 50, "kb")
kb = box("Kibana (2+ instances)\n- Dashboards, Discover, Lens\n- Cross-cluster search over\n  clusterA:auth-logs-*, clusterB:auth-logs-*\n- Alerting: rules run every 1 min",
         1360, 190, 260, 140, "kb")
sec = box("Security\nSSO: SAML / OIDC (corporate IdP)\nRBAC roles + Kibana Spaces per team\nAudit log of who viewed or changed what",
          1360, 360, 260, 110, "kb")
alr = box("Alert actions\n- Email / Slack / Teams\n- PagerDuty (on-call)\n- failed-login-alerts index (history)\n- Webhook -> SOAR / Jira ticket\nExample rule: > 20 failures from\none IP in 5 min, grouped by source.ip",
          1360, 510, 260, 170, "alr")
text("Same rule logic as the lab: Elasticsearch query rule, per-IP grouping, one alert per attacker.",
     1360, 690, 260, 60, 11, extra="fontColor=#555555;")

# ------------------------------------------------------------------ users ---
gU = group("Users (role-based access)", 1700, 70, 230, 870, "usr")
u1 = actor("SOC analyst (L1)", 1798, 110, "role: soc_analyst\ndashboards + Discover,\nacknowledge alerts")
u2 = actor("Detection engineer", 1798, 320, "role: detection_engineer\nedit rules, pipelines,\ndashboards")
u3 = actor("Platform admin", 1798, 530, "role: platform_admin\nclusters, users, upgrades")
u4 = actor("Manager / auditor", 1798, 740, "role: soc_viewer\nread-only dashboards")

# ------------------------------------------------------------------ edges ---
edge(gA, kafka, "Beats over TLS")
edge(gB, kafka, "Agent / Filebeat over TLS", extra="exitX=1;exitY=0.25;entryX=0;entryY=0.75;")
edge(s4, lpool, "syslog TCP 514", extra="exitX=1;exitY=0.5;entryX=0;entryY=0.75;")
edge(fleet, gB, "agent policies", dashed=True, color="#d79b00", extra="exitX=0;exitY=0.5;entryX=1;entryY=0.8;")
edge(kafka, lpool, "consume")
edge(lpool, cA, "bulk index (Site A)", extra="exitX=1;exitY=0.3;entryX=0;entryY=0.5;")
edge(lpool, cB, "bulk index (Site B)", extra="exitX=1;exitY=0.8;entryX=0;entryY=0.5;")
edge(cA, cB, "cross-cluster replication (CCR)", color="#82b366")
edge(cB, mon, "metrics", dashed=True, color="#666666", extra="exitX=0.25;exitY=1;entryX=0.5;entryY=0;")
edge(cB, snap, "snapshots", dashed=True, color="#666666", extra="exitX=0.75;exitY=1;entryX=0.5;entryY=0;")
edge(kb, cA, "search (CCS)", color="#9673a6", extra="exitX=0;exitY=0.5;entryX=1;entryY=0.5;")
edge(kb, cB, "search (CCS)", color="#9673a6", extra="exitX=0;exitY=0.85;entryX=1;entryY=0.4;")
edge(lb, kb, "")
edge(kb, sec, "", dashed=True, color="#9673a6", extra="endArrow=none;")
edge(sec, alr, "", dashed=True, color="#9673a6", extra="endArrow=none;")
edge(gU, lb, "HTTPS + SSO", color="#d6b656", extra="exitX=0;exitY=0.06;entryX=1;entryY=0.5;")

# ------------------------------------------------------------ lab legend ----
box("How this assignment maps to the diagram (local Docker Compose lab)\n"
    "3 servers' auth.log (bastion-01, web-01, db-01) -> 1 Filebeat -> 1 Logstash (pipeline auth.conf) -> 1-node Elasticsearch "
    "(daily auth-logs-YYYY.MM.dd, 30-day ILM) -> 1 Kibana (dashboard + Elasticsearch query rule). Users 'analyst' (soc_analyst) and "
    "'viewer' (soc_viewer) are real in the lab.\n"
    "Production adds: Kafka buffer, a Logstash pool, multi-node clusters with replicas, CCR to a DR site, cross-cluster search, "
    "TLS + SSO everywhere, and a separate monitoring cluster.",
    20, 965, 1910, 95, "grey", font=12, extra="align=left;spacingLeft=12;")

xml = ('<mxfile host="app.diagrams.net"><diagram id="arch" name="Multi-cluster ELK architecture">'
       '<mxGraphModel dx="1900" dy="1100" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" '
       'fold="1" page="1" pageScale="1" pageWidth="1950" pageHeight="1080" math="0" shadow="0"><root>'
       '<mxCell id="0"/><mxCell id="1" parent="0"/>' + "".join(cells) +
       '</root></mxGraphModel></diagram></mxfile>')
open(sys.argv[1], "w", encoding="utf-8", newline="\n").write(xml)
print("cells:", len(cells))
