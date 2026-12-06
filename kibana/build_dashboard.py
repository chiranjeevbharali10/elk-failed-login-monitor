#!/usr/bin/env python3
"""
Dashboard-as-code: builds kibana/failed-logins-dashboard.ndjson
(data views + Lens visualizations + the dashboard) with stable IDs.

    python kibana/build_dashboard.py      # regenerate the ndjson
    (kibana-setup imports it automatically on `docker compose up`)

Each panel answers one question from the assignment:
  KPI row      total failed logins (24h), unique attacker IPs, usernames targeted,
               successful logins from external IPs (compromise indicator)
  Over time    failed logins over time, stacked by target host
  Spikes       failures per 5 minutes with a dashed line at the alert threshold (20)
  Top IPs      top 10 source IPs with country, ASN, users tried, first/last seen
  Patterns     top targeted usernames, failures by country, external successes,
               alert history written by the Kibana rule
"""
import json
from pathlib import Path

DV = "auth-logs-dv"                 # data view on auth-logs-*
ALERT_DV = "failed-login-alerts-dv"  # data view on failed-login-alerts
FAILED = "tags:failed_login"
THRESHOLD = 20                       # keep in sync with kibana/rule.json


# ---------------------------------------------------------------- columns ---
def count(label="Failed logins"):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "count",
            "isBucketed": False, "scale": "ratio", "sourceField": "___records___",
            "params": {"emptyAsNull": False}}


def unique(field, label):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "unique_count",
            "isBucketed": False, "scale": "ratio", "sourceField": field, "params": {"emptyAsNull": False}}


def date_hist(interval="auto", label="Time"):
    return {"label": label, "customLabel": True, "dataType": "date", "operationType": "date_histogram",
            "sourceField": "@timestamp", "isBucketed": True, "scale": "interval",
            "params": {"interval": interval, "includeEmptyRows": True, "dropPartials": False}}


def terms(field, label, size=10, order_col="count", dtype="string"):
    return {"label": label, "customLabel": True, "dataType": dtype, "operationType": "terms",
            "sourceField": field, "isBucketed": True, "scale": "ordinal",
            "params": {"size": size, "orderBy": {"type": "column", "columnId": order_col},
                       "orderDirection": "desc", "otherBucket": False, "missingBucket": False,
                       "parentFormat": {"id": "terms"}}}


def last_value(field, label):
    return {"label": label, "customLabel": True, "dataType": "string", "operationType": "last_value",
            "isBucketed": False, "scale": "ordinal", "sourceField": field,
            "params": {"sortField": "@timestamp", "showArrayValues": True}}


def minmax(op, field, label, dtype="date"):
    return {"label": label, "customLabel": True, "dataType": dtype, "operationType": op,
            "isBucketed": False, "scale": "ratio" if dtype == "number" else "interval",
            "sourceField": field, "params": {"emptyAsNull": True}}


def static(value, label):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "static_value",
            "isStaticValue": True, "isBucketed": False, "scale": "ratio",
            "params": {"value": str(value)}, "references": []}


# ------------------------------------------------------------------ lens ----
def lens(vid, title, vis_type, layers, visualization, query="", dv=DV, description=""):
    """layers: {layer_id: {col_id: column, ...}} (dict order = column order)."""
    return {
        "type": "lens", "id": vid,
        "attributes": {
            "title": title, "description": description, "visualizationType": vis_type,
            "state": {
                "datasourceStates": {"formBased": {"layers": {
                    lid: {"columns": cols, "columnOrder": list(cols), "incompleteColumns": {},
                          "sampling": 1, "ignoreGlobalFilters": False}
                    for lid, cols in layers.items()}}},
                "visualization": visualization,
                "query": {"query": query, "language": "kuery"},
                "filters": [], "internalReferences": [], "adHocDataViews": {},
            },
        },
        "references": [{"type": "index-pattern", "id": dv, "name": f"indexpattern-datasource-layer-{lid}"}
                       for lid in layers],
    }


def metric(vid, title, col, query, color, subtitle=""):
    return lens(vid, title, "lnsMetric", {"l1": {"m": col}},
                {"layerId": "l1", "layerType": "data", "metricAccessor": "m", "color": color,
                 "subtitle": subtitle}, query)


def table(vid, title, cols, query, dv=DV, description=""):
    return lens(vid, title, "lnsDatatable", {"l1": cols},
                {"layerId": "l1", "layerType": "data", "columns": [{"columnId": c} for c in cols],
                 "rowHeight": "single", "headerRowHeight": "single"}, query, dv, description)


def xy(vid, title, cols, series, x, y, split=None, query=FAILED, extra_layers=None, extra_vis=None,
       legend=True, description=""):
    layers = {"l1": cols, **(extra_layers or {})}
    vis_layers = [{"layerId": "l1", "layerType": "data", "seriesType": series, "xAccessor": x,
                   "accessors": [y], **({"splitAccessor": split} if split else {})}] + (extra_vis or [])
    return lens(vid, title, "lnsXY", layers, {
        "legend": {"isVisible": legend, "position": "right"}, "valueLabels": "hide",
        "fittingFunction": "None", "preferredSeriesType": series, "layers": vis_layers,
        "axisTitlesVisibilitySettings": {"x": False, "yLeft": True, "yRight": True},
    }, query, description=description)


# ------------------------------------------------------------- objects ------
objects = [
    {"type": "index-pattern", "id": DV, "attributes": {
        "title": "auth-logs-*", "name": "SSH auth logs", "timeFieldName": "@timestamp"}, "references": []},
    {"type": "index-pattern", "id": ALERT_DV, "attributes": {
        "title": "failed-login-alerts", "name": "Failed-login alert history", "timeFieldName": "@timestamp"},
     "references": []},

    metric("kpi-failed-24h", "Total failed logins", count(), FAILED, "#BD271E", "in selected time range (default 24h)"),
    metric("kpi-attacker-ips", "Unique source IPs with failures", unique("source.ip", "Source IPs"), FAILED,
           "#D6BF57", "distinct attackers"),
    metric("kpi-usernames", "Usernames targeted", unique("user.name", "Usernames"), FAILED, "#6092C0",
           "dictionary attacks try many"),
    metric("kpi-ext-success", "Successful logins from external IPs",
           count("External successes"), "event.outcome:success and source.ip_type:external", "#E7664C",
           "should be 0 - investigate if not"),

    xy("viz-failed-over-time", "Failed logins over time (by target host)",
       {"ts": date_hist(), "host": terms("host.name", "Host", 5), "count": count()},
       "bar_stacked", "ts", "count", split="host"),

    xy("viz-spikes-5m", f"Spike detection: failed logins per 5 minutes vs alert threshold ({THRESHOLD})",
       {"ts": date_hist("5m"), "count": count()}, "line", "ts", "count",
       extra_layers={"ref": {"thr": static(THRESHOLD, f"Alert threshold ({THRESHOLD} per 5 min, per IP)")}},
       extra_vis=[{"layerId": "ref", "layerType": "referenceLine", "accessors": ["thr"],
                   "yConfig": [{"forAccessor": "thr", "axisMode": "left", "color": "#E7664C",
                                "lineStyle": "dashed", "lineWidth": 2, "textVisibility": True}]}],
       description="Buckets above the dashed line are periods where the alert could fire."),

    table("viz-top-ips", "Top 10 source IPs generating failed logins", {
        "ip": terms("source.ip", "Source IP", 10, dtype="ip"),
        "count": count(),
        "country": last_value("source.geo.country_name", "Country"),
        "asn": last_value("source.as.organization.name", "Network (ASN)"),
        "users": unique("user.name", "Usernames tried"),
        "first": minmax("min", "@timestamp", "First seen"),
        "last": minmax("max", "@timestamp", "Last seen"),
    }, FAILED),

    xy("viz-top-users", "Top targeted usernames",
       {"user": terms("user.name", "Username", 12), "count": count()}, "bar_horizontal", "user", "count",
       legend=False),

    xy("viz-by-country", "Failed logins by source country",
       {"country": terms("source.geo.country_name", "Country", 10), "count": count()},
       "bar_horizontal", "country", "count", legend=False),

    table("viz-ext-success", "Successful logins from external IPs (possible compromise)", {
        "ip": terms("source.ip", "Source IP", 20, dtype="ip"),
        "user": terms("user.name", "User", 5),
        "host": terms("host.name", "Host", 5),
        "count": count("Logins"),
        "last": minmax("max", "@timestamp", "Last login"),
    }, "event.outcome:success and source.ip_type:external",
        description="Compare with the Top IPs table: an IP with many failures AND a success is a likely compromise."),

    table("viz-alert-history", "Alert history (written by the Kibana rule)", {
        "ip": terms("source_ip", "Source IP", 20, order_col="max"),
        "max": minmax("max", "failed_count", "Peak failures in window", "number"),
        "count": count("Times alerted"),
        "last": minmax("max", "@timestamp", "Last alert"),
    }, "", dv=ALERT_DV),
]

# -------------------------------------------------------------- layout ------
# Grid is 48 columns wide.
layout = [
    ("kpi-failed-24h",       0,  0, 12,  7),
    ("kpi-attacker-ips",    12,  0, 12,  7),
    ("kpi-usernames",       24,  0, 12,  7),
    ("kpi-ext-success",     36,  0, 12,  7),
    ("viz-failed-over-time", 0,  7, 48, 13),
    ("viz-spikes-5m",        0, 20, 48, 13),
    ("viz-top-ips",          0, 33, 30, 18),
    ("viz-top-users",       30, 33, 18, 18),
    ("viz-by-country",       0, 51, 18, 14),
    ("viz-ext-success",     18, 51, 30, 14),
    ("viz-alert-history",    0, 65, 48, 11),
]
panels, refs = [], []
for i, (vid, x, y, w, h) in enumerate(layout):
    pid = f"p{i}"
    panels.append({"type": "lens", "panelIndex": pid, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid},
                   "embeddableConfig": {"enhancements": {}}, "panelRefName": f"panel_{pid}"})
    refs.append({"type": "lens", "id": vid, "name": f"{pid}:panel_{pid}"})

objects.append({
    "type": "dashboard", "id": "ssh-failed-logins-dashboard",
    "attributes": {
        "title": "SSH Failed Login Monitoring",
        "description": "Failed SSH logins across bastion-01, web-01 and db-01: volume, spikes, attackers, targets and alerts.",
        "panelsJSON": json.dumps(panels),
        "optionsJSON": json.dumps({"useMargins": True, "syncColors": True, "syncCursor": True,
                                   "syncTooltips": True, "hidePanelTitles": False}),
        "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
        "refreshInterval": {"pause": False, "value": 60000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"},
                                                                  "filter": []})},
    },
    "references": refs,
})

# Tell Kibana these objects are already in the current (8.19) format, so the
# import does not try to migrate them from an ancient Lens/dashboard schema.
TYPE_VERSIONS = {"lens": "8.9.0", "dashboard": "10.3.0", "index-pattern": "8.0.0"}
for o in objects:
    o["coreMigrationVersion"] = "8.8.0"
    o["typeMigrationVersion"] = TYPE_VERSIONS[o["type"]]

out = Path(__file__).resolve().parent / "failed-logins-dashboard.ndjson"
out.write_text("".join(json.dumps(o) + "\n" for o in objects), encoding="utf-8", newline="\n")
print(f"Wrote {len(objects)} saved objects to {out}")
