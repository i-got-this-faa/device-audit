#!/usr/bin/env bash
# OPS05 #144: run the fleet load scenarios against a real PostgreSQL.
# Usage: tools/fleet-load.sh [ci|full] [report.json]
# Needs TEST_DATABASE_URL (a role that can create databases).
set -euo pipefail
profile="${1:-ci}"
report="${2:-fleet-load-report.json}"
: "${TEST_DATABASE_URL:?TEST_DATABASE_URL must point at a PostgreSQL the load may create databases in}"
cd "$(dirname "$0")/.."
DEVICE_AUDIT_FLEET_LOAD=1 FLEET_LOAD_PROFILE="$profile" FLEET_LOAD_REPORT="$(realpath -m "$report")" \
  go test ./internal/controller -run '^TestFleetLoad$' -count=1 -v -timeout 30m
echo "report: $report"
