#!/usr/bin/env bash
# Aegis Day 2 lab teardown.
# Deletes a namespace only after the root-controlled state record and live identity match.
# Preflights every recorded existing namespace before deleting any.
# Does not delete resources based on names alone.
# Does not kill processes.
# Does not change host interfaces, host routes, host forwarding, or host firewall rules.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lab/common.sh
source "${SCRIPT_DIR}/common.sh"

add_remaining() {
  local ns="$1"
  local existing
  for existing in "${remaining[@]+"${remaining[@]}"}"; do
    [[ -z "${existing}" ]] && continue
    if [[ "${existing}" == "${ns}" ]]; then
      return 0
    fi
  done
  remaining+=("${ns}")
}

# Inspect every recorded namespace before any deletion.
# Abort on identity mismatch, running processes, or inspection failure.
preflight_recorded_namespaces() {
  local ns current recorded pids

  for ns in "${!STATE_IDS[@]}"; do
    if ! namespace_exists "${ns}"; then
      log "Recorded namespace ${ns} is already gone."
      continue
    fi

    recorded="${STATE_IDS[${ns}]}"
    if ! current="$(ip netns exec "${ns}" readlink /proc/self/ns/net)"; then
      fail "Could not read the identity of namespace ${ns}. Aborting before deleting any namespace. Ownership record preserved at ${STATE_FILE}."
    fi
    if [[ ! "${current}" =~ ^net:\[[0-9]+\]$ ]]; then
      fail "Unexpected identity format for namespace ${ns}: ${current}. Aborting before deleting any namespace. Ownership record preserved at ${STATE_FILE}."
    fi
    if [[ "${current}" != "${recorded}" ]]; then
      fail "Namespace ${ns} exists but does not match the recorded identity. Ownership is uncertain. Aborting before deleting any namespace. Ownership record preserved at ${STATE_FILE}."
    fi

    if ! pids="$(ip netns pids "${ns}")"; then
      fail "Could not inspect processes in namespace ${ns}. Aborting before deleting any namespace. Ownership record preserved at ${STATE_FILE}."
    fi
    if [[ -n "${pids//[$' \t\r\n']/}" ]]; then
      printf 'Processes still running in namespace %s:\n%s\n' "${ns}" "${pids}" >&2
      fail "Namespace ${ns} still has running processes. Aborting before deleting any namespace. Do not kill processes automatically. Ownership record preserved at ${STATE_FILE}."
    fi
  done
}

# Keep the ownership record for any namespace that could not be removed.
# Each remaining namespace is written at most once.
delete_verified_namespaces() {
  local ns current recorded
  remaining=()

  for ns in "${!STATE_IDS[@]}"; do
    if ! namespace_exists "${ns}"; then
      log "Recorded namespace ${ns} is already gone."
      unset "STATE_IDS[${ns}]"
      continue
    fi

    recorded="${STATE_IDS[${ns}]}"
    if ! current="$(ip netns exec "${ns}" readlink /proc/self/ns/net)"; then
      add_remaining "${ns}"
      local other
      for other in "${!STATE_IDS[@]}"; do
        add_remaining "${other}"
      done
      write_state_file "partial" "${remaining[@]}"
      fail "Could not re-check the identity of namespace ${ns}. Ownership is uncertain. State preserved at ${STATE_FILE}."
    fi
    if [[ "${current}" != "${recorded}" ]]; then
      add_remaining "${ns}"
      local other
      for other in "${!STATE_IDS[@]}"; do
        add_remaining "${other}"
      done
      write_state_file "partial" "${remaining[@]}"
      fail "Namespace ${ns} exists but does not match the recorded identity. Ownership is uncertain. State preserved at ${STATE_FILE}."
    fi

    log "Deleting verified Aegis namespace ${ns}..."
    if ip netns del "${ns}"; then
      unset "STATE_IDS[${ns}]"
    else
      printf 'ERROR: failed to delete namespace %s.\n' "${ns}" >&2
      add_remaining "${ns}"
    fi
  done

  if [[ "${#remaining[@]}" -gt 0 ]]; then
    write_state_file "partial" "${remaining[@]}"
    fail "Teardown incomplete. Ownership record preserved at ${STATE_FILE}."
  fi
}

main() {
  local before after

  require_linux
  require_root
  require_commands uname ip cat awk readlink stat chown chmod mv rm rmdir
  load_verified_state

  before="$(host_network_snapshot)"
  preflight_recorded_namespaces
  delete_verified_namespaces

  after="$(host_network_snapshot)"
  if [[ "${after}" != "${before}" ]]; then
    fail "Host networking changed while deleting verified Aegis namespaces."
  fi

  rm -f "${STATE_FILE}"
  rmdir "${STATE_DIR}" >/dev/null 2>&1 || true

  log "Aegis lab teardown complete. Only identity-verified Aegis namespaces were removed."
}

main "$@"
