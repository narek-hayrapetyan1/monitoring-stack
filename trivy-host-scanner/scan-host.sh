#!/bin/sh
set -eu
INTERVAL="${SCAN_INTERVAL_SECONDS:-21600}"
SEVERITY="${TRIVY_SEVERITY:-HIGH,CRITICAL}"
OUT="/textfile/trivy_host.prom"
TMP="/textfile/trivy_host.prom.tmp"

while true; do
  TS="$(date +%s)"
  JSON="$(mktemp)"
  trivy fs --quiet --skip-dirs /host/proc --skip-dirs /host/sys --skip-dirs /host/dev --severity "$SEVERITY" --format json --output "$JSON" /host || true

  CRITICAL="$(grep -o '"Severity":"CRITICAL"' "$JSON" | wc -l | tr -d ' ')"
  HIGH="$(grep -o '"Severity":"HIGH"' "$JSON" | wc -l | tr -d ' ')"
  TOTAL="$((CRITICAL + HIGH))"

  {
    echo '# HELP trivy_host_vulnerabilities Number of host filesystem vulnerabilities found by Trivy.'
    echo '# TYPE trivy_host_vulnerabilities gauge'
    echo "trivy_host_vulnerabilities{severity=\"CRITICAL\"} $CRITICAL"
    echo "trivy_host_vulnerabilities{severity=\"HIGH\"} $HIGH"
    echo "trivy_host_vulnerabilities{severity=\"TOTAL\"} $TOTAL"
    echo '# HELP trivy_host_last_scan_timestamp_seconds Unix timestamp of the last host scan.'
    echo '# TYPE trivy_host_last_scan_timestamp_seconds gauge'
    echo "trivy_host_last_scan_timestamp_seconds $TS"
  } > "$TMP"
  mv "$TMP" "$OUT"
  rm -f "$JSON"
  sleep "$INTERVAL"
done
