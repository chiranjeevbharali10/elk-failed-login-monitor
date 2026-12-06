#!/usr/bin/env python3
"""
Runs every query in queries/dev-tools-queries.txt against Elasticsearch and
prints a short summary of each result - handy to prove the queries work.

    python scripts/run_queries.py
"""
import base64, json, re, urllib.error, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV = dict(l.split("=", 1) for l in (ROOT / ".env").read_text().splitlines()
           if "=" in l and not l.lstrip().startswith("#"))
AUTH = "Basic " + base64.b64encode(f"elastic:{ENV['ELASTIC_PASSWORD']}".encode()).decode()

text = (ROOT / "queries" / "dev-tools-queries.txt").read_text(encoding="utf-8")
# A request = optional "# comment" title, a "VERB path" line, then an optional JSON body.
blocks = re.split(r"\n(?=# \d+\. )", text)
for block in blocks:
    m = re.search(r"^(GET|POST|PUT) (\S+)\n?(.*)", block, re.S | re.M)
    if not m:
        continue
    title = block.strip().splitlines()[0].lstrip("# ")
    method, path, body = m.group(1), m.group(2), m.group(3).strip()
    req = urllib.request.Request(f"http://localhost:9200/{path}", method=method,
                                 data=body.encode() if body else None,
                                 headers={"Authorization": AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read().decode()
    except urllib.error.HTTPError as e:
        print(f"\n### {title}\n  FAILED HTTP {e.code}: {e.read().decode()[:300]}")
        continue
    print(f"\n### {title}")
    if path.startswith("_query"):
        print("  " + "\n  ".join(raw.splitlines()[:8]))
        continue
    res = json.loads(raw)
    if "count" in res:
        print(f"  count = {res['count']}")
    elif "aggregations" in res:
        for name, agg in res["aggregations"].items():
            buckets = agg.get("buckets", [])
            print(f"  {name}: {len(buckets)} buckets")
            for b in buckets[:5]:
                extra = {k: (v.get("value") if isinstance(v, dict) and "value" in v else
                             v.get("doc_count") if isinstance(v, dict) and "doc_count" in v else None)
                         for k, v in b.items() if isinstance(v, dict)}
                extra = {k: v for k, v in extra.items() if v is not None}
                print(f"    {b.get('key_as_string', b.get('key'))}: {b['doc_count']} {extra or ''}")
    elif "hits" in res:
        for h in res["hits"]["hits"]:
            print("   ", json.dumps(h["_source"]))
    else:
        print("  " + json.dumps(res)[:300])
