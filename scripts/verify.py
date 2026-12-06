#!/usr/bin/env python3
"""
End-to-end check: does Elasticsearch contain exactly what the generator wrote?

  python scripts/verify.py                  # uses .env for the elastic password

Checks
  1. cluster health
  2. document count == generated lines - noise lines (CRON/systemd-logind dropped)
  3. zero _grokparsefailure documents
  4. failed_login count, in total and per source IP, == logs/ground_truth.json
  5. the compromise (success after failures) is visible
  6. Kibana objects exist (data view, dashboard, alert rule) - if kibana-setup ran

Exit code 0 = all checks passed.
Only documents up to generated_at_utc are compared, so lines added later by
--live mode do not break the checks.
"""
import base64, json, sys, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV = dict(l.split("=", 1) for l in (ROOT / ".env").read_text().splitlines()
           if "=" in l and not l.lstrip().startswith("#"))
AUTH = "Basic " + base64.b64encode(f"elastic:{ENV['ELASTIC_PASSWORD']}".encode()).decode()


def call(url, body=None, kibana=False):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": AUTH, "Content-Type": "application/json",
                                          **({"kbn-xsrf": "true"} if kibana else {})})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


ES, KB = "http://localhost:9200", "http://localhost:5601"
truth = json.loads((ROOT / "logs" / "ground_truth.json").read_text())
HIST = {"range": {"@timestamp": {"lte": truth["generated_at_utc"]}}}   # ignore --live lines
ok = True


def check(name, cond, detail=""):
    global ok
    ok &= bool(cond)
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


health = call(f"{ES}/_cluster/health")["status"]
check("cluster health is green/yellow", health in ("green", "yellow"), health)

docs = call(f"{ES}/auth-logs-*/_count", {"query": HIST})["count"]
check("document count matches generator", docs == truth["expected_documents_in_elasticsearch"],
      f"es={docs} expected={truth['expected_documents_in_elasticsearch']}")

bad = call(f"{ES}/auth-logs-*/_count", {"query": {"term": {"tags": "_grokparsefailure"}}})["count"]
check("no grok parse failures", bad == 0, f"{bad} unparsed")

res = call(f"{ES}/auth-logs-*/_search", {
    "size": 0, "query": {"bool": {"filter": [{"term": {"tags": "failed_login"}}, HIST]}},
    "aggs": {"by_ip": {"terms": {"field": "source.ip", "size": 500}}}})
total = res["hits"]["total"]["value"]
check("total failed logins match", total == truth["total_failed_logins"],
      f"es={total} expected={truth['total_failed_logins']}")
es_ips = {b["key"]: b["doc_count"] for b in res["aggregations"]["by_ip"]["buckets"]}
diff = {ip: (es_ips.get(ip), n) for ip, n in truth["failed_logins_by_ip"].items() if es_ips.get(ip) != n}
check("failed logins per source IP match", not diff and len(es_ips) == len(truth["failed_logins_by_ip"]),
      f"{len(es_ips)} IPs compared" if not diff else f"mismatches={diff}")

cip = truth["scenarios"]["compromise"]["ip"]
succ = call(f"{ES}/auth-logs-*/_count", {"query": {"bool": {"filter": [
    {"term": {"source.ip": cip}}, {"term": {"event.outcome": "success"}}]}}})["count"]
check("compromise visible (success from attacker IP)", succ >= 1, f"{cip} successes={succ}")

try:
    found = call(f"{KB}/api/saved_objects/_find?type=dashboard&search_fields=title&search=SSH*", kibana=True)["total"]
    check("Kibana dashboard imported", found >= 1)
    rules = call(f"{KB}/api/alerting/rules/_find?search_fields=name&search=SSH*", kibana=True)["data"]
    check("Kibana alert rule exists and is enabled", any(r["enabled"] for r in rules),
          ", ".join(r["name"] for r in rules))
except Exception as e:  # Kibana not up yet - not fatal for the ingest checks
    print(f"[SKIP] Kibana checks ({e})")

print("\nALL CHECKS PASSED" if ok else "\nSOME CHECKS FAILED")
sys.exit(0 if ok else 1)
