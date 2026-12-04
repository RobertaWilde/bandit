#!/usr/bin/env bash
#
# Acceptance matrix for the Bandit rule -> policy severity mapping feature.
#
# Runs the shipped three policy sets against examples/policy_demo/gate_sample.py
# and verifies:
#   1. strict   (gate LOW)    -> exit 1, all 9 findings block;
#   2. balanced (gate MEDIUM) -> exit 1, exactly 7 findings block
#      (B105 B301 B307 B324 B403 B506 B602);
#   3. permissive (gate HIGH, all mapped LOW) -> exit 0, 0 block;
#   4. policy-missing (incomplete map) -> exit 2 and the missing rule IDs
#      are reported instead of falling back to a default severity;
#   5. mapping-change preview (team-baseline -> balanced) reports
#      5 -> 7 blocking findings with B105/B403 newly blocking.
#
# Usage:
#   bash scripts/verify_policy_gate.sh
#
# Override the Bandit executable with BANDIT_BIN=/path/to/bandit.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
POLICY_DIR="${ROOT}/examples/policies"
FIXTURE="${ROOT}/examples/policy_demo/gate_sample.py"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bandit-policy-accept.XXXXXX")"
LOG_DIR="${ROOT}/artifacts"
LOG_FILE="${LOG_DIR}/policy-acceptance.log"

mkdir -p "${LOG_DIR}"

if [ -n "${BANDIT_BIN:-}" ]; then
  BANDIT="${BANDIT_BIN}"
elif [ -x "${ROOT}/.venv/bin/bandit" ]; then
  BANDIT="${ROOT}/.venv/bin/bandit"
elif command -v bandit >/dev/null 2>&1; then
  BANDIT="bandit"
else
  echo "ERROR: cannot find bandit; install the package or set BANDIT_BIN" >&2
  exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
# Reuse the interpreter behind the bandit launcher so the JSON/YAML checker
# can import bandit and PyYAML even when the system python lacks them.
if [ "${PYTHON_BIN}" = "python3" ] && [ -f "${BANDIT}" ]; then
  SHEBANG="$(head -n 1 "${BANDIT}" 2>/dev/null || true)"
  case "${SHEBANG}" in
    \#!*)
      CANDIDATE="${SHEBANG##\#!}"
      CANDIDATE="$(echo "${CANDIDATE}" | awk '{print $1}')"
      if [ -x "${CANDIDATE}" ]; then
        PYTHON_BIN="${CANDIDATE}"
      fi
      ;;
  esac
fi
PASS=0
FAIL=0

log() {
  echo "$@" | tee -a "${LOG_FILE}"
}

record() {
  if [ "$1" = "OK" ]; then
    PASS=$((PASS + 1))
    log "  [PASS] $2"
  else
    FAIL=$((FAIL + 1))
    log "  [FAIL] $2"
  fi
}

: > "${LOG_FILE}"
log "Bandit policy-gate acceptance"
log "root     : ${ROOT}"
log "bandit   : ${BANDIT} ($(${BANDIT} --version 2>/dev/null | head -1 || echo 'version unknown'))"
log "fixture  : ${FIXTURE}"
log "workdir  : ${WORK_DIR}"
log ""

# check_matrix <policy_name> <expected_rc> <expected_blocked_csv>
check_matrix() {
  local name="$1" expected_rc="$2" expected_blocked="$3"
  local policy="${POLICY_DIR}/policy-${name}.yaml"
  local report="${WORK_DIR}/${name}.json"
  local stderr="${WORK_DIR}/${name}.stderr"

  log "== policy set: ${name} =="
  "${BANDIT}" --policy "${policy}" -f json -o "${report}" \
      "${FIXTURE}" >"${WORK_DIR}/${name}.stdout" 2>"${stderr}"
  local rc=$?

  if [ "${rc}" -eq "${expected_rc}" ]; then
    record OK "${name}: exit code ${rc} (expected ${expected_rc})"
  else
    record FAIL "${name}: exit code ${rc}, expected ${expected_rc}"
  fi

  "${PYTHON_BIN}" - "$report" "${policy}" "${expected_blocked}" <<'PYCHECK'
import json
import sys

from bandit.core import policy as bp

report_path, policy_path, expected_csv = sys.argv[1:4]
with open(report_path, encoding="utf-8") as handle:
    report = json.load(handle)
policy = bp.load_policy_file(policy_path)
actual = {
    item["test_id"]
    for item in report["results"]
    if policy.blocks(item["issue_severity"])
}
expected = {part.strip() for part in expected_csv.split(",") if part.strip()}
if actual == expected:
    print(f"  [CHECK] blocked set matches: {sorted(actual)}")
    sys.exit(0)
print(f"  [CHECK] blocked set mismatch: expected {sorted(expected)}, "
      f"got {sorted(actual)}")
sys.exit(1)
PYCHECK
  if [ $? -eq 0 ]; then
    record OK "${name}: blocked rule set matches expectation"
  else
    record FAIL "${name}: blocked rule set mismatch (see ${report})"
  fi
  log ""
}

check_matrix strict 1 "B101,B105,B301,B307,B324,B403,B404,B506,B602"
check_matrix balanced 1 "B105,B301,B307,B324,B403,B506,B602"
check_matrix permissive 0 ""

log "== negative: missing mapping must error =="
MISSING_STDERR="${WORK_DIR}/missing.stderr"
"${BANDIT}" --policy "${POLICY_DIR}/policy-missing.yaml" \
    "${FIXTURE}" >"${WORK_DIR}/missing.stdout" 2>"${MISSING_STDERR}"
MISSING_RC=$?
if [ "${MISSING_RC}" -eq 2 ]; then
  record OK "policy-missing: exit code 2"
else
  record FAIL "policy-missing: exit code ${MISSING_RC}, expected 2"
fi
MISSING_OK=1
for rule_id in B101 B105 B403 B404; do
  if grep -q "${rule_id}" "${MISSING_STDERR}" && \
     grep -q "missing a mapping" "${MISSING_STDERR}"; then
    record OK "policy-missing: error names ${rule_id}"
  else
    record FAIL "policy-missing: error missing ${rule_id}"
    MISSING_OK=0
  fi
done
grep -q "will not use the plugin default severity" "${MISSING_STDERR}" \
  && record OK "policy-missing: explicitly refuses default severity" \
  || record FAIL "policy-missing: missing 'no default' explanation"
log ""

log "== impact preview: team-baseline -> balanced =="
PREVIEW_OUT="${WORK_DIR}/preview.txt"
"${BANDIT}" --policy "${POLICY_DIR}/policy-balanced.yaml" \
    --policy-baseline "${POLICY_DIR}/team-baseline.yaml" \
    --preview-policy "${FIXTURE}" >"${PREVIEW_OUT}" 2>"${WORK_DIR}/preview.err"
PREVIEW_RC=$?
if [ "${PREVIEW_RC}" -eq 0 ]; then
  record OK "preview: exit code 0"
else
  record FAIL "preview: exit code ${PREVIEW_RC}, expected 0"
fi
for needle in \
  "baseline 5 blocking finding(s) -> candidate 7 blocking finding(s)" \
  "2 newly blocking" \
  "NEWLY BLOCKING" \
  "B105" "B403"; do
  if grep -qF "${needle}" "${PREVIEW_OUT}"; then
    record OK "preview output contains: ${needle}"
  else
    record FAIL "preview output missing: ${needle}"
  fi
done
log ""

log "== summary =="
log "passed checks: ${PASS}"
log "failed checks: ${FAIL}"
log "full log    : ${LOG_FILE}"
log "temp reports: ${WORK_DIR}"

if [ "${FAIL}" -ne 0 ]; then
  log "ACCEPTANCE RESULT: FAIL"
  exit 1
fi
log "ACCEPTANCE RESULT: PASS"
exit 0
