#!/usr/bin/env bash
#
# Policy canary (fork-only, mel-con).
#
# End-to-end check that the real weaver binary, with the real policies in
# ./policies, still produces the findings we expect on a tiny fixture registry.
# OPA unit tests feed hand-written JSON to the policies; this test catches the
# case where weaver's resolved-registry shape drifts (for example after a
# weaver upgrade) and a policy silently stops matching anything.
#
#   violations/  every definition MUST be rejected; the finding IDs must equal
#                expected-violations.txt exactly (no more, no fewer)
#   clean/       near-misses for every policy; MUST produce zero findings
#
# Usage:
#   tests/policy-canary/run.sh                 # uses `weaver` on PATH, else the pinned container
#   WEAVER=/path/to/weaver tests/policy-canary/run.sh

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"

run_weaver() {
  local registry="$1"
  if [[ -n "${WEAVER:-}" ]] || command -v weaver >/dev/null 2>&1; then
    "${WEAVER:-weaver}" registry check --v2 --quiet \
      --registry="$root/$registry" \
      --policy="$root/policies" \
      --diagnostic-format json --diagnostic-stdout
  else
    local image
    image="docker.io/$(awk '$4=="weaver" {print $2}' "$root/dependencies.Dockerfile")"
    docker run --rm -u "$(id -u):$(id -g)" \
      --mount "type=bind,source=$root,target=/home/weaver/repo,readonly" \
      "$image" registry check --v2 --quiet \
      --registry="/home/weaver/repo/$registry" \
      --policy=/home/weaver/repo/policies \
      --diagnostic-format json --diagnostic-stdout
  fi
}

# Prints one policy finding ID per line, sorted. Non-policy diagnostics are ignored.
finding_ids() {
  python3 -c '
import json, sys
raw = sys.stdin.read()
start = raw.find("[")
items = json.loads(raw[start:]) if start != -1 else []
for item in items:
    err = item.get("error", {})
    if isinstance(err, dict) and err.get("type") == "policy_violation":
        print(err["violation"]["id"])
' | sort
}

fail=0

echo "policy-canary: violations/ must produce exactly the expected findings"
actual="$(run_weaver tests/policy-canary/violations || true)"
actual_ids="$(printf '%s' "$actual" | finding_ids)"
expected_ids="$(grep -v '^#' "$here/expected-violations.txt" | sed '/^$/d' | sort)"
if [[ "$actual_ids" == "$expected_ids" ]]; then
  echo "  OK ($(printf '%s\n' "$actual_ids" | wc -l | tr -d ' ') findings)"
else
  echo "  FAIL: finding IDs differ (< expected, > actual)"
  diff <(printf '%s\n' "$expected_ids") <(printf '%s\n' "$actual_ids") | sed 's/^/    /' || true
  fail=1
fi

echo "policy-canary: clean/ must produce zero findings"
if clean_out="$(run_weaver tests/policy-canary/clean)"; then
  clean_ids="$(printf '%s' "$clean_out" | finding_ids)"
  if [[ -z "$clean_ids" ]]; then
    echo "  OK"
  else
    echo "  FAIL: unexpected findings:"
    printf '%s\n' "$clean_ids" | sed 's/^/    /'
    fail=1
  fi
else
  echo "  FAIL: weaver exited non-zero on the clean registry"
  printf '%s' "$clean_out" | finding_ids | sed 's/^/    /'
  fail=1
fi

exit "$fail"
