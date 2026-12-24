#!/usr/bin/env bash
# Aegis Day 2 baseline connectivity test.
# Validates topology first, then tests gateway reachability and blocked inter-zone traffic.
# Temporary IPv4 forwarding is enabled only inside aeg-fw, and only after those checks pass.
# Cleanup traps restore forwarding on EXIT, SIGINT, and SIGTERM. SIGKILL cannot be trapped.
# Refuses to run when a firewall policy is already loaded in aeg-fw.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lab/common.sh
source "${SCRIPT_DIR}/../lab/common.sh"

RESTORE_DONE=0

validate_topology() {
  log "Phase 0: preliminary topology validation"
  require_complete_topology
  log "PASS: topology, addresses, routes, and forwarding defaults"
}

# Restore forwarding in aeg-fw only when that namespace still matches the record.
# Mark restoration complete only after the disable commands succeed and IPv4 forwarding reads as 0.
restore_fw_forwarding() {
  local ipv4

  if [[ "${RESTORE_DONE}" -eq 1 ]]; then
    return 0
  fi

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

  if ! ipv4="$(ip netns exec "${NS_FW}" sysctl -n net.ipv4.ip_forward)"; then
    printf 'ERROR: could not read IPv4 forwarding in %s after restoration.\n' "${NS_FW}" >&2
    return 1
  fi
  if [[ "${ipv4}" != "0" ]]; then
    printf 'ERROR: IPv4 forwarding in %s is still %s after restoration.\n' "${NS_FW}" "${ipv4}" >&2
    return 1
  fi

  RESTORE_DONE=1
  return 0
}

# Baseline forwarding checks are invalid after a firewall policy is loaded.
refuse_if_firewall_loaded() {
  local ruleset

  if ! command -v nft >/dev/null 2>&1; then
    fail "Cannot confirm whether a firewall policy is loaded: nft is missing."
  fi

  ruleset="$(inspect ip netns exec "${NS_FW}" nft list ruleset)"
  if [[ -n "${ruleset//[$' \t\r\n']/}" ]]; then
    fail "A firewall policy is loaded in ${NS_FW}. Refusing to run the Day 2 baseline tests."
  fi
}

verify_fw_forwarding_disabled() {
  local ipv4
  if ! namespace_matches_record "${NS_FW}"; then
    fail "Cannot verify forwarding: aeg-fw identity does not match the Aegis record."
  fi
  ipv4="$(read_ns_ipv4_forward "${NS_FW}")"
  if [[ "${ipv4}" != "0" ]]; then
    fail "IPv4 forwarding in ${NS_FW} is not disabled after testing."
  fi
}

on_exit() {
  local exit_code=$?
  if ! restore_fw_forwarding; then
    printf 'ERROR: forwarding restoration failed in %s.\n' "${NS_FW}" >&2
    exit_code=1
  fi
  exit "${exit_code}"
}

on_signal() {
  local signal_name="$1"
  printf 'Received %s; restoring forwarding if aeg-fw is still the recorded namespace.\n' "${signal_name}" >&2
  if ! restore_fw_forwarding; then
    printf 'ERROR: forwarding restoration failed in %s after %s.\n' "${NS_FW}" "${signal_name}" >&2
    exit 1
  fi
  exit 130
}

# Positive test: ping must succeed and all three replies must arrive.
expect_ping_ok() {
  local ns="$1"
  local dest="$2"
  local label="$3"
  local output rc

  log "CHECK: ${label} (${ns} -> ${dest}) should receive 3/3 replies"
  set +e
  output="$(ip netns exec "${ns}" ping -c 3 -W 2 "${dest}" 2>&1)"
  rc=$?
  set -e
  printf '%s\n' "${output}"

  if [[ "${rc}" -eq 2 ]]; then
    fail "Execution error during positive ping for ${label}."
  fi
  if [[ "${rc}" -ne 0 ]]; then
    fail "Positive ping failed for ${label}."
  fi
  if [[ "${output}" != *"3 packets transmitted, 3 received, 0% packet loss"* ]]; then
    fail "Positive ping for ${label} did not receive all three replies."
  fi
  log "PASS: ${label}"
}

# Negative test: only a clean 3-packet loss is accepted. Other errors abort.
expect_ping_loss() {
  local ns="$1"
  local dest="$2"
  local label="$3"
  local output rc

  log "CHECK: ${label} (${ns} -> ${dest}) should lose 3/3 packets while forwarding is off"
  set +e
  output="$(ip netns exec "${ns}" ping -c 3 -W 1 "${dest}" 2>&1)"
  rc=$?
  set -e
  printf '%s\n' "${output}"

  if [[ "${rc}" -eq 0 ]]; then
    fail "Negative ping unexpectedly succeeded for ${label}."
  fi
  if [[ "${rc}" -ne 1 ]]; then
    fail "Execution error during negative ping for ${label} (exit ${rc})."
  fi
  if [[ "${output}" != *"3 packets transmitted, 0 received, 100% packet loss"* ]]; then
    fail "Negative ping for ${label} did not show expected packet loss."
  fi
  log "PASS: ${label} (expected packet loss)"
}

main() {
  require_linux
  require_root
  require_commands uname ip ping cat awk basename sort sysctl readlink stat tr nft
  check_isolated_host
  require_recorded_lab_complete
  refuse_if_firewall_loaded

  trap on_exit EXIT
  trap 'on_signal SIGINT' INT
  trap 'on_signal SIGTERM' TERM

  validate_topology

  log "Phase 1: local gateway reachability"
  expect_ping_ok "${NS_EMP}" "10.10.10.1" "employee to employee gateway"
  expect_ping_ok "${NS_SRV}" "10.10.20.1" "server to server gateway"
  expect_ping_ok "${NS_GST}" "10.10.30.1" "guest to guest gateway"

  log "Phase 2: no inter-endpoint IPv4 routing while forwarding is disabled"
  expect_ping_loss "${NS_EMP}" "10.10.20.10" "employee to server before forwarding"
  expect_ping_loss "${NS_GST}" "10.10.20.10" "guest to server before forwarding"
  expect_ping_loss "${NS_GST}" "10.10.10.10" "guest to employee before forwarding"

  log "Phase 3: temporary IPv4 forwarding inside ${NS_FW} only"
  log "These checks are routing sanity tests, not an approved security policy."
  set_ns_ipv4_forward "${NS_FW}" 1
  if [[ "$(read_ns_ipv4_forward "${NS_FW}")" != "1" ]]; then
    fail "Could not enable temporary IPv4 forwarding in ${NS_FW}."
  fi

  expect_ping_ok "${NS_EMP}" "10.10.20.10" "employee to server after forwarding"
  expect_ping_ok "${NS_GST}" "10.10.20.10" "guest to server after forwarding"
  expect_ping_ok "${NS_GST}" "10.10.10.10" "guest to employee after forwarding"

  log "Restoring IPv4 forwarding to disabled in ${NS_FW}..."
  if ! restore_fw_forwarding; then
    fail "Forwarding restoration failed in ${NS_FW}."
  fi
  verify_fw_forwarding_disabled

  trap - EXIT INT TERM
  log "All baseline checks passed. IPv4 forwarding is disabled in ${NS_FW}."
  log "Note: SIGKILL cannot be handled by cleanup traps. If the test is killed with SIGKILL, confirm forwarding is disabled before continuing."
}

main "$@"
