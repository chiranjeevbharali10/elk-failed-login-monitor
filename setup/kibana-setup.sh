#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# One-shot Kibana bootstrap (runs after Kibana is healthy). Idempotent.
#   1. RBAC roles soc_analyst / soc_viewer   (Kibana role API: has feature privileges)
#   2. Data views + Lens visualizations + dashboard  (saved-objects import)
#   3. Connectors: Server log + Index
#   4. Alert rule: >20 failed logins from one IP in 5 minutes
# ---------------------------------------------------------------------------
set -euo pipefail

KB="http://kibana:5601"
AUTH="elastic:${ELASTIC_PASSWORD}"

# kb METHOD PATH [BODY_FILE] -> prints HTTP code, response in /tmp/resp.json
kb() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -s -o /tmp/resp.json -w '%{http_code}' -u "$AUTH" -X "$method" "$KB$path" \
         -H 'kbn-xsrf: true' -H 'Content-Type: application/json' --data-binary "@$body"
  else
    curl -s -o /tmp/resp.json -w '%{http_code}' -u "$AUTH" -X "$method" "$KB$path" -H 'kbn-xsrf: true'
  fi
}
must() {  # must CODE WHAT
  if [[ "$1" != 2* ]]; then echo "FAILED $2 (HTTP $1):"; cat /tmp/resp.json; echo; exit 1; fi
  echo "OK   $2"
}

echo "== Waiting for Kibana =="
until curl -s -u "$AUTH" "$KB/api/status" | grep -q '"level":"available"'; do sleep 5; done

echo "== Roles =="
for role in soc_analyst soc_viewer; do
  must "$(kb PUT "/api/security/role/$role" "/setup/roles/$role.json")" "role $role"
done

echo "== Dashboard (data views + visualizations) =="
code=$(curl -s -o /tmp/resp.json -w '%{http_code}' -u "$AUTH" -X POST \
       "$KB/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: true' \
       -F "file=@/kibana/failed-logins-dashboard.ndjson")
must "$code" "import failed-logins-dashboard.ndjson"
grep -q '"success":true' /tmp/resp.json || { echo "import reported errors:"; cat /tmp/resp.json; exit 1; }

echo "== Connectors =="
for c in "3c1a9f4e-5b6d-4c2e-8f7a-1d2e3f4a5b01:server-log" "3c1a9f4e-5b6d-4c2e-8f7a-1d2e3f4a5b02:alert-index"; do
  id="${c%%:*}"; file="/kibana/connectors/${c##*:}.json"
  code=$(kb POST "/api/actions/connector/$id" "$file")
  if [[ "$code" == 409 ]]; then echo "OK   connector $id already exists"; else must "$code" "connector $id"; fi
done

echo "== Alert rule =="
RULE_ID="7e2b1c9d-4a3f-4e8b-9c1d-2f3e4a5b6c07"   # fixed UUID (Kibana requires UUIDs for objects with encrypted secrets)
if [[ "$(kb GET "/api/alerting/rule/$RULE_ID")" == 200 ]]; then
  # Re-create so edits to rule.json are always applied.
  must "$(kb DELETE "/api/alerting/rule/$RULE_ID")" "delete old rule"
fi
must "$(kb POST "/api/alerting/rule/$RULE_ID" /kibana/rule.json)" "rule $RULE_ID"

echo "== Kibana setup complete =="
echo "Dashboard: http://localhost:5601/app/dashboards#/view/ssh-failed-logins-dashboard"
