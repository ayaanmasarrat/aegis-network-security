#!/usr/bin/env bash
# Aegis Day 2 lab teardown.
# Deletes a namespace only after the root-controlled state record and live identity match.
# Does not delete resources based on names alone.
# Does not change host interfaces, host routes, host forwarding, or host firewall rules.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lab/common.sh
source "${SCRIPT_DIR}/common.sh"

# Keep the ownership record for any namespace that could not be removed.
delete_verified_namespaces() {
  local ns
  local remaining=()

  for ns in "${!STATE_IDS[@]}"; do
    if ! namespace_exists "${ns}"; then
      log "Recorded namespace ${ns} is already gone."
      unset "STATE_IDS[${ns}]"
      continue
    fi

    if ! namespace_matches_record "${ns}"; then
      remaining+=("${ns}")
      # Keep any namespaces not yet examined, plus this uncertain one.
      local other
      for other in "${!STATE_IDS[@]}"; do
        if [[ "${other}" != "${ns}" ]]; then
          remaining+=("${other}")
        fi
      done
      write_state_file "partial" "${remaining[@]}"
      fail "Namespace ${ns} exists but does not match the recorded identity. Ownership is uncertain. State preserved at ${STATE_FILE}."
    fi

    log "Deleting verified Aegis namespace ${ns}..."
    if ip netns del "${ns}"; then
      unset "STATE_IDS[${ns}]"
    else
      printf 'ERROR: failed to delete namespace %s.\n' "${ns}" >&2
      remaining+=("${ns}")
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
