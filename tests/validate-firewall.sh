#!/usr/bin/env bash
# Aegis Day 4 firewall validation wrapper.
# Safety checks stay in Bash. The Python engine runs as a child so these traps
# remain available. Does not change host networking or the VM root firewall.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=lab/common.sh
source "${REPO_ROOT}/lab/common.sh"

APPROVED_FILE="${REPO_ROOT}/firewall/aegis.approved.txt"
FLOWS_FILE="${SCRIPT_DIR}/expected_flows.json"
ENGINE_FILE="${SCRIPT_DIR}/firewall_validation.py"
EVIDENCE_ROOT="${AEGIS_EVIDENCE_ROOT:-/var/tmp}"
EVIDENCE_DIR=""
PYTHON_PID=""
PYTHON_STARTTIME=""
HOST_RULESET_BEFORE_FILE=""
HOST_RULESET_CAPTURED=0
CLEANUP_DONE=0
WRAPPER_OK=0
ENGINE_WAIT_SECONDS=900
STOP_WAIT_SECONDS=10

require_approved_snapshot() {
  if [[ ! -f "${APPROVED_FILE}" ]]; then
    fail "Approved snapshot is missing: ${APPROVED_FILE}. Create it from the reviewed VM ruleset; this script will not generate it."
  fi
  if [[ ! -s "${APPROVED_FILE}" ]]; then
    fail "Approved snapshot is empty: ${APPROVED_FILE}."
  fi
}

compare_fw_snapshot() {
  local current_file="$1"
  dump_ns_stateless_ruleset "${NS_FW}" "${current_file}"
  if ! cmp -s "${current_file}" "${APPROVED_FILE}"; then
    fail "Installed ${NS_FW} stateless ruleset does not match ${APPROVED_FILE}."
  fi
}

compare_root_ruleset() {
  local after_file="$1"
  if [[ "${HOST_RULESET_CAPTURED}" -ne 1 ]]; then
    printf 'ERROR: VM root ruleset was not captured before validation.\n' >&2
    return 1
  fi
  dump_host_stateless_ruleset "${after_file}"
  if ! cmp -s "${HOST_RULESET_BEFORE_FILE}" "${after_file}"; then
    printf 'ERROR: VM root nftables ruleset changed during validation.\n' >&2
    return 1
  fi
  return 0
}

restore_forwarding() {
  if ! namespace_matches_record "${NS_FW}"; then
    printf 'ERROR: cannot restore forwarding because %s does not match the recorded identity.\n' "${NS_FW}" >&2
    return 1
  fi
  if ! set_ns_ipv4_forward "${NS_FW}" 0; then
    printf 'ERROR: failed to disable IPv4 forwarding in %s.\n' "${NS_FW}" >&2
    return 1
  fi
  if ipv6_forward_supported "${NS_FW}"; then
    if ! ip netns exec "${NS_FW}" sysctl -w net.ipv6.conf.all.forwarding=0 >/dev/null; then
      printf 'ERROR: failed to disable IPv6 forwarding in %s.\n' "${NS_FW}" >&2
      return 1
    fi
  fi
  if [[ "$(read_ns_ipv4_forward "${NS_FW}")" != "0" ]]; then
    printf 'ERROR: IPv4 forwarding in %s is not disabled after restoration.\n' "${NS_FW}" >&2
    return 1
  fi
  return 0
}

wait_owned_process() {
  local pid="$1"
  local starttime="$2"
  local timeout_seconds="$3"
  local elapsed=0
  local limit=$((timeout_seconds * 5))

  while process_identity_matches "${pid}" "${starttime}"; do
    if [[ "${elapsed}" -ge "${limit}" ]]; then
      return 1
    fi
    sleep 0.2
    elapsed=$((elapsed + 1))
  done
  return 0
}

stop_owned_python() {
  if [[ -z "${PYTHON_PID}" || -z "${PYTHON_STARTTIME}" ]]; then
    return 0
  fi
  if process_identity_matches "${PYTHON_PID}" "${PYTHON_STARTTIME}"; then
    kill -TERM "${PYTHON_PID}" 2>/dev/null || true
    if ! wait_owned_process "${PYTHON_PID}" "${PYTHON_STARTTIME}" "${STOP_WAIT_SECONDS}"; then
      if process_identity_matches "${PYTHON_PID}" "${PYTHON_STARTTIME}"; then
        kill -KILL "${PYTHON_PID}" 2>/dev/null || true
        wait_owned_process "${PYTHON_PID}" "${PYTHON_STARTTIME}" "${STOP_WAIT_SECONDS}" || true
      fi
    fi
  fi
  PYTHON_PID=""
  PYTHON_STARTTIME=""
}

stop_recorded_owned_children() {
  local identity_file pid starttime
  identity_file="${EVIDENCE_DIR}/child-identities.txt"
  [[ -f "${identity_file}" ]] || return 0

  while IFS=' ' read -r pid starttime; do
    [[ -z "${pid}" || -z "${starttime}" ]] && continue
    if process_identity_matches "${pid}" "${starttime}"; then
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done < "${identity_file}"

  sleep 1

  while IFS=' ' read -r pid starttime; do
    [[ -z "${pid}" || -z "${starttime}" ]] && continue
    if process_identity_matches "${pid}" "${starttime}"; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
  done < "${identity_file}"
}

verify_no_test_processes() {
  local ns pids
  for ns in "${ALL_NAMESPACES[@]}"; do
    if ! pids="$(ip netns pids "${ns}")"; then
      printf 'ERROR: could not inspect processes in %s during cleanup.\n' "${ns}" >&2
      return 1
    fi
    if [[ -n "${pids//[$' \t\r\n']/}" ]]; then
      printf 'ERROR: processes remain in namespace %s:\n%s\n' "${ns}" "${pids}" >&2
      return 1
    fi
  done
  return 0
}

cleanup() {
  local rc=$?
  local cleanup_ok=1

  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    exit "${rc}"
  fi
  CLEANUP_DONE=1
  trap '' INT TERM HUP

  if [[ -n "${STATE_IDS[${NS_FW}]-}" ]]; then
    if [[ -n "${EVIDENCE_DIR}" ]]; then
      printf 'Cleanup: disabling IPv4 forwarding in identity-verified %s.\n' "${NS_FW}" >&2
    fi
    if ! restore_forwarding; then
      cleanup_ok=0
    fi
  fi

  stop_owned_python
  if [[ -n "${EVIDENCE_DIR}" ]]; then
    stop_recorded_owned_children
  fi

  if [[ -n "${STATE_IDS[${NS_FW}]-}" ]]; then
    if ! verify_no_test_processes; then
      cleanup_ok=0
    fi
    if ! restore_forwarding; then
      cleanup_ok=0
    fi
  fi

  if [[ "${HOST_RULESET_CAPTURED}" -eq 1 && -n "${EVIDENCE_DIR}" ]]; then
    if ! compare_root_ruleset "${EVIDENCE_DIR}/root-ruleset-cleanup.txt"; then
      cleanup_ok=0
    fi
  fi

  if [[ -n "${EVIDENCE_DIR}" ]]; then
    {
      printf 'cleanup_ok=%s\n' "${cleanup_ok}"
      printf 'forwarding_ipv4=%s\n' "$(read_ns_ipv4_forward "${NS_FW}" 2>/dev/null || printf 'unreadable')"
    } > "${EVIDENCE_DIR}/cleanup.txt" || true
  fi

  if [[ "${cleanup_ok}" -ne 1 ]]; then
    printf 'ERROR: validation cleanup failed. Confirm forwarding is disabled and no test processes remain.\n' >&2
    rc=1
  elif [[ "${WRAPPER_OK}" -ne 1 && "${rc}" -eq 0 ]]; then
    rc=1
  fi
  exit "${rc}"
}

on_signal() {
  printf 'Received %s; running validation cleanup.\n' "$1" >&2
  exit 130
}

run_preflight() {
  require_linux
  require_root
  require_commands uname ip cat awk basename sort sysctl readlink stat nft conntrack python3 ping tcpdump cmp sha256sum tr date mkdir chmod mktemp sleep
  check_isolated_host
  require_recorded_lab_complete
  require_complete_topology
  require_namespaces_idle
  require_approved_snapshot
}

main() {
  local engine_rc=0

  if [[ "${1-}" == "--preflight-only" ]]; then
    run_preflight
    local snapshot_tmp
    snapshot_tmp="$(mktemp)"
    compare_fw_snapshot "${snapshot_tmp}"
    rm -f "${snapshot_tmp}"
    log "Day 4 preflight checks passed."
    return 0
  fi

  run_preflight

  if [[ ! -f "${FLOWS_FILE}" || ! -f "${ENGINE_FILE}" ]]; then
    fail "Validation engine files are missing."
  fi

  if ! EVIDENCE_DIR="$(mktemp -d "${EVIDENCE_ROOT}/aegis-day4-validation-XXXXXXXX")"; then
    fail "Could not create a unique evidence directory."
  fi
  chmod 0700 "${EVIDENCE_DIR}"
  HOST_RULESET_BEFORE_FILE="${EVIDENCE_DIR}/root-ruleset-before.txt"
  dump_host_stateless_ruleset "${HOST_RULESET_BEFORE_FILE}"
  HOST_RULESET_CAPTURED=1
  : > "${EVIDENCE_DIR}/child-identities.txt"
  chmod 0600 "${EVIDENCE_DIR}/child-identities.txt"

  trap cleanup EXIT
  trap 'on_signal SIGINT' INT
  trap 'on_signal SIGTERM' TERM
  trap 'on_signal SIGHUP' HUP

  compare_fw_snapshot "${EVIDENCE_DIR}/fw-ruleset-pre.txt"
  sha256sum "${APPROVED_FILE}" > "${EVIDENCE_DIR}/approved-policy.sha256"
  log "Approved snapshot matched the installed ${NS_FW} ruleset."
  log "Evidence directory: ${EVIDENCE_DIR}"

  export AEGIS_IDENTITY_FILE="${EVIDENCE_DIR}/child-identities.txt"
  export AEGIS_FW_IDENTITY="${STATE_IDS[${NS_FW}]}"
  export AEGIS_WRAPPER_ACTIVE=1

  set +e
  python3 "${ENGINE_FILE}" \
    --mode suite \
    --flows "${FLOWS_FILE}" \
    --approved "${APPROVED_FILE}" \
    --evidence-dir "${EVIDENCE_DIR}" &
  PYTHON_PID=$!
  PYTHON_STARTTIME="$(process_starttime "${PYTHON_PID}")"
  if ! wait_owned_process "${PYTHON_PID}" "${PYTHON_STARTTIME}" "${ENGINE_WAIT_SECONDS}"; then
    printf 'ERROR: Python validation runner exceeded the bounded wait.\n' >&2
    engine_rc=1
    stop_owned_python
  else
    wait "${PYTHON_PID}"
    engine_rc=$?
    PYTHON_PID=""
    PYTHON_STARTTIME=""
  fi
  set -e

  compare_fw_snapshot "${EVIDENCE_DIR}/fw-ruleset-post.txt"
  if ! compare_root_ruleset "${EVIDENCE_DIR}/root-ruleset-after.txt"; then
    fail "VM root nftables ruleset changed during validation."
  fi

  if [[ "${engine_rc}" -ne 0 ]]; then
    fail "Firewall validation engine reported failure. See ${EVIDENCE_DIR}."
  fi

  WRAPPER_OK=1
  log "Firewall validation engine finished. Cleanup will verify forwarding and processes."
  log "Evidence: ${EVIDENCE_DIR}"
}

main "$@"
