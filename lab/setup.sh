#!/usr/bin/env bash
# Aegis Day 2 lab setup.
# Creates four isolated network namespaces and three veth pairs inside those namespaces.
# Does not change host interfaces, host routes, host forwarding, or host firewall rules.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lab/common.sh
source "${SCRIPT_DIR}/common.sh"

SETUP_COMPLETE=0
CREATED_NAMESPACES=()
HOST_SNAPSHOT_BEFORE=""

check_conflicts() {
  local ns

  if [[ -e "${STATE_FILE}" ]]; then
    fail "Aegis lab state already exists at ${STATE_FILE}. Run lab/teardown.sh first."
  fi

  for ns in "${ALL_NAMESPACES[@]}"; do
    if namespace_exists "${ns}"; then
      fail "Namespace name conflict: ${ns} already exists. Aborting without changing it."
    fi
  done
}

write_current_state() {
  local status="$1"
  if [[ "${#CREATED_NAMESPACES[@]}" -eq 0 ]]; then
    return
  fi
  write_state_file "${status}" "${CREATED_NAMESPACES[@]}"
}

create_namespace() {
  local ns="$1"
  local identity

  ip netns add "${ns}"
  if ! identity="$(ip netns exec "${ns}" readlink /proc/self/ns/net)"; then
    printf 'ERROR: namespace %s was created but its identity could not be read. It was left in place because ownership is uncertain.\n' "${ns}" >&2
    fail "Created namespace ${ns} but could not read its identity. Ownership is uncertain."
  fi
  if [[ ! "${identity}" =~ ^net:\[[0-9]+\]$ ]]; then
    printf 'ERROR: namespace %s was created but its identity format was unexpected. It was left in place.\n' "${ns}" >&2
    fail "Created namespace ${ns} but its identity format was unexpected: ${identity}"
  fi

  STATE_IDS["${ns}"]="${identity}"
  CREATED_NAMESPACES+=("${ns}")
  write_current_state "partial"

  ip netns exec "${ns}" ip link set lo up
  disable_ns_forwarding "${ns}"
}

# Create both veth ends directly in their namespaces. No host-namespace veth is used.
connect_zone() {
  local ns="$1"
  local fw_end="$2"
  local host_addr="$3"
  local fw_addr="$4"
  local gateway="$5"

  ip link add eth0 netns "${ns}" type veth peer name "${fw_end}" netns "${NS_FW}"

  ip netns exec "${ns}" ip addr add "${host_addr}" dev eth0
  ip netns exec "${ns}" ip link set eth0 up
  ip netns exec "${ns}" ip route add default via "${gateway}"

  ip netns exec "${NS_FW}" ip addr add "${fw_addr}" dev "${fw_end}"
  ip netns exec "${NS_FW}" ip link set "${fw_end}" up
}

confirm_host_unchanged() {
  local after
  after="$(host_network_snapshot)"
  if [[ "${after}" != "${HOST_SNAPSHOT_BEFORE}" ]]; then
    fail "Host networking changed during setup. Cleanup will keep the ownership record if removal is incomplete."
  fi
}

# Delete a namespace only when its live identity still matches this run's record.
try_delete_owned_namespace() {
  local ns="$1"
  local listed current recorded

  recorded="${STATE_IDS[${ns}]-}"
  if [[ -z "${recorded}" ]]; then
    printf 'ERROR: no recorded identity for %s. Leaving it in place.\n' "${ns}" >&2
    return 1
  fi

  if ! listed="$(ip netns list)"; then
    printf 'ERROR: could not list namespaces while cleaning up %s.\n' "${ns}" >&2
    return 1
  fi
  if ! grep -Eq "^${ns}([[:space:]]|$)" <<<"${listed}"; then
    return 0
  fi

  if ! current="$(ip netns exec "${ns}" readlink /proc/self/ns/net)"; then
    printf 'ERROR: could not verify identity of %s. Leaving it in place.\n' "${ns}" >&2
    return 1
  fi
  if [[ "${current}" != "${recorded}" ]]; then
    printf 'ERROR: namespace %s identity does not match the Aegis record. Leaving it in place.\n' "${ns}" >&2
    return 1
  fi
  if ! ip netns del "${ns}"; then
    printf 'ERROR: failed to delete namespace %s.\n' "${ns}" >&2
    return 1
  fi
  return 0
}

# On failure, remove only verified resources. Keep the state file if anything remains.
cleanup_partial() {
  local exit_code=$?
  local ns
  local remaining=()

  if [[ "${SETUP_COMPLETE}" -eq 1 ]]; then
    return
  fi

  if [[ "${#CREATED_NAMESPACES[@]}" -gt 0 ]]; then
    printf 'Setup failed; removing only namespaces whose identities still match this run.\n' >&2
    for ns in "${CREATED_NAMESPACES[@]}"; do
      if try_delete_owned_namespace "${ns}"; then
        unset "STATE_IDS[${ns}]"
      else
        remaining+=("${ns}")
      fi
    done
  fi

  if [[ "${#remaining[@]}" -gt 0 ]]; then
    CREATED_NAMESPACES=("${remaining[@]}")
    write_current_state "partial"
    printf 'ERROR: cleanup incomplete. Ownership record preserved at %s\n' "${STATE_FILE}" >&2
  else
    rm -f "${STATE_FILE}"
    rmdir "${STATE_DIR}" >/dev/null 2>&1 || true
  fi

  exit "${exit_code}"
}

main() {
  require_linux
  require_root
  require_commands uname ip cat mkdir awk basename grep readlink stat chown chmod mv rm rmdir sysctl
  check_isolated_host
  check_conflicts

  HOST_SNAPSHOT_BEFORE="$(host_network_snapshot)"
  trap cleanup_partial EXIT

  log "Creating Aegis namespaces..."
  create_namespace "${NS_FW}"
  create_namespace "${NS_EMP}"
  create_namespace "${NS_SRV}"
  create_namespace "${NS_GST}"

  log "Creating veth pairs directly inside the namespaces..."
  connect_zone "${NS_EMP}" "fw-emp" "10.10.10.10/24" "10.10.10.1/24" "10.10.10.1"
  connect_zone "${NS_SRV}" "fw-srv" "10.10.20.10/24" "10.10.20.1/24" "10.10.20.1"
  connect_zone "${NS_GST}" "fw-gst" "10.10.30.10/24" "10.10.30.1/24" "10.10.30.1"

  disable_ns_forwarding "${NS_FW}"
  disable_ns_forwarding "${NS_EMP}"
  disable_ns_forwarding "${NS_SRV}"
  disable_ns_forwarding "${NS_GST}"

  confirm_host_unchanged
  write_current_state "complete"
  SETUP_COMPLETE=1
  trap - EXIT

  log "Aegis lab setup complete."
  log "IPv4 and IPv6 forwarding remain disabled in every namespace."
  log "Next: sudo bash tests/baseline.sh"
}

main "$@"
