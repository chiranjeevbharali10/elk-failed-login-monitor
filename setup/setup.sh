#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# One-shot Elasticsearch bootstrap. Runs once after es01 is healthy.
# Idempotent: safe to run again (every call is a PUT/upsert).
# ---------------------------------------------------------------------------
set -euo pipefail

ES="http://es01:9200"
AUTH="elastic:${ELASTIC_PASSWORD}"

# es_put PATH FILE_OR_JSON  -> PUT and fail loudly on any non-2xx response
es_put() {
  local path="$1" body="$2" code
  if [[ -f "$body" ]]; then body="$(cat "$body")"; fi
  code=$(curl -s -o /tmp/resp.json -w '%{http_code}' -u "$AUTH" \
         -X PUT "$ES$path" -H 'Content-Type: application/json' -d "$body")
  if [[ "$code" != 2* ]]; then
    echo "FAILED PUT $path (HTTP $code):"; cat /tmp/resp.json; echo; exit 1
  fi
  echo "OK   PUT $path"
}

echo "== Waiting for Elasticsearch =="
until curl -s -u "$AUTH" "$ES/_cluster/health" | grep -qE '"status":"(green|yellow)"'; do sleep 3; done

echo "== Built-in user passwords =="
es_put /_security/user/kibana_system/_password "{\"password\":\"${KIBANA_SYSTEM_PASSWORD}\"}"

echo "== Index lifecycle + template =="
es_put /_ilm/policy/auth-logs-policy      /setup/ilm-policy.json
es_put /_index_template/auth-logs         /setup/index-template.json

echo "== Index that the alert's Index connector writes to =="
if ! curl -s -o /dev/null -f -u "$AUTH" "$ES/failed-login-alerts"; then
  es_put /failed-login-alerts /setup/alerts-index.json
else
  echo "OK   failed-login-alerts already exists"
fi

echo "== Roles and users =="
# logstash_writer is a pure Elasticsearch role (no Kibana access).
es_put /_security/role/logstash_writer /setup/roles/logstash_writer.json
es_put /_security/user/logstash_internal \
  "{\"password\":\"${LOGSTASH_WRITER_PASSWORD}\",\"roles\":[\"logstash_writer\"],\"full_name\":\"Logstash pipeline writer\"}"
# Human users. Their roles (soc_analyst / soc_viewer) include Kibana feature
# privileges, so they are created through the Kibana API in kibana-setup.sh.
es_put /_security/user/analyst \
  "{\"password\":\"${ANALYST_PASSWORD}\",\"roles\":[\"soc_analyst\"],\"full_name\":\"SOC Analyst (Tier 1)\"}"
es_put /_security/user/viewer \
  "{\"password\":\"${VIEWER_PASSWORD}\",\"roles\":[\"soc_viewer\"],\"full_name\":\"Manager (read-only dashboards)\"}"

echo "== Elasticsearch setup complete =="
