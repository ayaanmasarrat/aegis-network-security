#!/usr/bin/env bash
# Shared helpers for the Aegis Day 2 lab scripts.
# This file is sourced by setup, teardown, and baseline. It does not run by itself.

# Guard against running this file directly.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  printf 'ERROR: source lab/common.sh from another script; do not run it directly.\n' >&2
  exit 1
fi

STATE_DIR="/run/aegis"
STATE_FILE="${STATE_DIR}/lab.state"
STATE_HEADER="AEGIS_LAB_V2"

NS_EMP="aeg-emp"
NS_SRV="aeg-srv"
NS_GST="aeg-gst"
NS_FW="aeg-fw"
ALL_NAMESPACES=("${NS_FW}" "${NS_EMP}" "${NS_SRV}" "${NS_GST}")

export LC_ALL=C

log() {
  printf '%s\n' "$*"
}

fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "Missing required command: $1"
}

require_linux() {
  local os
  os="$(uname -s 2>/dev/null || true)"
  if [[ "${os}" != "Linux" ]]; then
    fail "This script must run on Linux (Ubuntu 24.04 LTS VM). Detected: ${os:-unknown}"
  fi
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    fail "This script must run as root inside the isolated Ubuntu VM."
  fi
}

require_commands() {
  local cmd
  for cmd in "$@"; do
    need_cmd "${cmd}"
  done
}

# Run a network inspection command. Abort if the command itself fails.
inspect() {
  local output
  if ! output="$("$@")"; then
    fail "Network inspection command failed: $*"
  fi
  printf '%s\n' "${output}"
}

host_network_snapshot() {
  inspect ip -o link show
  inspect ip -4 addr show
  inspect ip -4 route show table all
  inspect ip -6 addr show
  inspect ip -6 route show table all
}

# True when a routing-table line belongs only to loopback.
route_is_loopback_only() {
  local line="$1"
  [[ "${line}" == *" dev lo"* || "${line}" == *" dev lo "* ]]
}

# Fail closed unless the host namespace is isolated.
# Inspection failures abort. Additional routing tables are included.
check_isolated_host() {
  local path iface operstate carrier line addr_line

  if [[ ! -d /sys/class/net ]]; then
    fail "Cannot inspect host interfaces: /sys/class/net is missing."
  fi

  for path in /sys/class/net/*; do
    [[ -e "${path}" ]] || fail "Cannot inspect host interfaces."
    iface="$(basename "${path}")"
    [[ "${iface}" == "lo" ]] && continue

    if [[ ! -r "${path}/operstate" ]]; then
      fail "Cannot inspect operstate of host interface ${iface}."
    fi
    if ! operstate="$(cat "${path}/operstate")"; then
      fail "Failed to read operstate of host interface ${iface}."
    fi

    carrier="unknown"
    if [[ -e "${path}/carrier" ]]; then
      if carrier="$(cat "${path}/carrier" 2>/dev/null)"; then
        :
      elif [[ "${operstate}" == "down" ]]; then
        # A down interface often cannot report carrier. That is not treated as connected.
        carrier="0"
      else
        fail "Cannot inspect carrier of host interface ${iface}."
      fi
    fi

    if [[ "${operstate}" == "up" || "${carrier}" == "1" ]]; then
      fail "Fail closed: unexpected connected host interface ${iface} (operstate=${operstate}, carrier=${carrier})."
    fi
  done

  local ipv4_addrs ipv6_addrs ipv4_routes ipv6_routes

  ipv4_addrs="$(inspect ip -4 -o addr show)"
  while IFS= read -r addr_line; do
    [[ -z "${addr_line}" ]] && continue
    iface="$(awk '{ print $2 }' <<<"${addr_line}")"
    iface="${iface%%@*}"
    iface="${iface%:}"
    if [[ "${iface}" != "lo" ]]; then
      fail "Fail closed: host interface ${iface} has an IPv4 address: ${addr_line}"
    fi
  done <<<"${ipv4_addrs}"

  ipv6_addrs="$(inspect ip -6 -o addr show)"
  while IFS= read -r addr_line; do
    [[ -z "${addr_line}" ]] && continue
    iface="$(awk '{ print $2 }' <<<"${addr_line}")"
    iface="${iface%%@*}"
    iface="${iface%:}"
    if [[ "${iface}" != "lo" ]]; then
      fail "Fail closed: host interface ${iface} has an IPv6 address: ${addr_line}"
    fi
  done <<<"${ipv6_addrs}"

  ipv4_routes="$(inspect ip -4 route show table all)"
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    if route_is_loopback_only "${line}"; then
      continue
    fi
    fail "Fail closed: external IPv4 route exists in the host namespace: ${line}"
  done <<<"${ipv4_routes}"

  ipv6_routes="$(inspect ip -6 route show table all)"
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    if route_is_loopback_only "${line}"; then
      continue
    fi
    fail "Fail closed: external IPv6 route exists in the host namespace: ${line}"
  done <<<"${ipv6_routes}"
}

# Return 0 if the namespace is present, 1 if inspection succeeded and it is absent.
# Inspection failure aborts and is never treated as absence.
# Accepts plain names and the assigned-ID form, for example: aeg-fw (id: 5).
namespace_exists() {
  local wanted="$1"
  local name listed line

  if ! listed="$(ip netns list)"; then
    fail "Namespace inspection failed: ip netns list"
  fi

  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    name="${line%%[[:space:]]*}"
    if [[ "${name}" == "${wanted}" ]]; then
      return 0
    fi
  done <<<"${listed}"
  return 1
}

# Return the kernel identity of a named namespace, for example net:[4026533001].
namespace_identity() {
  local ns="$1"
  local identity
  if ! identity="$(ip netns exec "${ns}" readlink /proc/self/ns/net)"; then
    fail "Could not read the identity of namespace ${ns}."
  fi
  if [[ ! "${identity}" =~ ^net:\[[0-9]+\]$ ]]; then
    fail "Unexpected identity format for namespace ${ns}: ${identity}"
  fi
  printf '%s\n' "${identity}"
}

# Namespace-scoped forwarding controls. Host sysctl values are not changed.
read_ns_ipv4_forward() {
  inspect ip netns exec "$1" sysctl -n net.ipv4.ip_forward
}

set_ns_ipv4_forward() {
  local ns="$1"
  local value="$2"
  ip netns exec "${ns}" sysctl -w "net.ipv4.ip_forward=${value}" >/dev/null
}

ipv6_forward_supported() {
  ip netns exec "$1" sysctl -n net.ipv6.conf.all.forwarding >/dev/null 2>&1
}

read_ns_ipv6_forward() {
  if ipv6_forward_supported "$1"; then
    inspect ip netns exec "$1" sysctl -n net.ipv6.conf.all.forwarding
  else
    printf 'absent\n'
  fi
}

disable_ns_forwarding() {
  local ns="$1"
  set_ns_ipv4_forward "${ns}" 0
  if ipv6_forward_supported "${ns}"; then
    ip netns exec "${ns}" sysctl -w net.ipv6.conf.all.forwarding=0 >/dev/null
  fi
}

require_forwarding_disabled() {
  local ns="$1"
  local ipv4 ipv6
  ipv4="$(read_ns_ipv4_forward "${ns}")"
  ipv6="$(read_ns_ipv6_forward "${ns}")"
  if [[ "${ipv4}" != "0" ]]; then
    fail "IPv4 forwarding is not disabled in ${ns}."
  fi
  if [[ "${ipv6}" != "0" && "${ipv6}" != "absent" ]]; then
    fail "IPv6 forwarding is not disabled in ${ns}."
  fi
}

# Root-only directory and file. A world-writable or foreign-owned record is rejected.
prepare_state_dir() {
  mkdir -p "${STATE_DIR}"
  chown root:root "${STATE_DIR}"
  chmod 0700 "${STATE_DIR}"
}

state_file_is_root_controlled() {
  local owner mode dir_owner dir_mode

  if [[ -L "${STATE_DIR}" || -L "${STATE_FILE}" ]]; then
    return 1
  fi
  if [[ ! -d "${STATE_DIR}" || ! -f "${STATE_FILE}" ]]; then
    return 1
  fi

  dir_owner="$(stat -c '%u' "${STATE_DIR}")"
  dir_mode="$(stat -c '%a' "${STATE_DIR}")"
  owner="$(stat -c '%u' "${STATE_FILE}")"
  mode="$(stat -c '%a' "${STATE_FILE}")"

  [[ "${dir_owner}" == "0" && "${owner}" == "0" ]] || return 1
  [[ "${dir_mode}" == "700" ]] || return 1
  [[ "${mode}" == "600" ]] || return 1
  return 0
}

write_state_file() {
  local status="$1"
  shift
  local ns identity tmp

  prepare_state_dir
  tmp="${STATE_FILE}.tmp"
  {
    printf '%s\n' "${STATE_HEADER}"
    printf 'status=%s\n' "${status}"
    for ns in "$@"; do
      identity="$(state_lookup_identity "${ns}")"
      printf '%s=%s\n' "${ns}" "${identity}"
    done
  } > "${tmp}"
  chown root:root "${tmp}"
  chmod 0600 "${tmp}"
  mv -f "${tmp}" "${STATE_FILE}"
}

# In-memory map used while writing state. Callers fill STATE_IDS[name]=identity.
declare -gA STATE_IDS=()

state_lookup_identity() {
  local ns="$1"
  if [[ -z "${STATE_IDS[${ns}]+set}" ]]; then
    fail "Missing recorded identity for namespace ${ns}."
  fi
  printf '%s\n' "${STATE_IDS[${ns}]}"
}

# Load and verify the ownership record. Sets STATE_STATUS and STATE_IDS.
load_verified_state() {
  local header status ns identity line
  STATE_IDS=()
  STATE_STATUS=""

  if [[ ! -f "${STATE_FILE}" ]]; then
    fail "No Aegis state file at ${STATE_FILE}. Ownership cannot be proven."
  fi
  if ! state_file_is_root_controlled; then
    fail "Aegis state at ${STATE_FILE} is not a root-controlled record. Aborting."
  fi

  header="$(awk 'NR==1 { print; exit }' "${STATE_FILE}")"
  status="$(awk -F= '/^status=/ { print $2; exit }' "${STATE_FILE}")"
  if [[ "${header}" != "${STATE_HEADER}" ]]; then
    fail "State file ${STATE_FILE} is not an Aegis lab marker. Aborting."
  fi
  if [[ "${status}" != "partial" && "${status}" != "complete" ]]; then
    fail "State file has unexpected status '${status}'. Aborting."
  fi
  STATE_STATUS="${status}"

  while IFS= read -r line; do
    [[ "${line}" == "${STATE_HEADER}" || "${line}" == status=* || -z "${line}" ]] && continue
    ns="${line%%=*}"
    identity="${line#*=}"
    case "${ns}" in
      aeg-emp|aeg-srv|aeg-gst|aeg-fw) ;;
      *) fail "State file contains unexpected namespace '${ns}'. Aborting." ;;
    esac
    if [[ ! "${identity}" =~ ^net:\[[0-9]+\]$ ]]; then
      fail "State file has an invalid identity for ${ns}. Aborting."
    fi
    if [[ -n "${STATE_IDS[${ns}]+set}" ]]; then
      fail "State file records namespace ${ns} more than once. Aborting."
    fi
    STATE_IDS["${ns}"]="${identity}"
  done < "${STATE_FILE}"
}

# Confirm a live namespace is the same object Aegis recorded.
namespace_matches_record() {
  local ns="$1"
  local current recorded

  recorded="${STATE_IDS[${ns}]-}"
  if [[ -z "${recorded}" ]]; then
    return 1
  fi
  if ! namespace_exists "${ns}"; then
    return 1
  fi
  current="$(namespace_identity "${ns}")"
  [[ "${current}" == "${recorded}" ]]
}

require_recorded_lab_complete() {
  local ns
  load_verified_state
  if [[ "${STATE_STATUS}" != "complete" ]]; then
    fail "Lab state is '${STATE_STATUS}', not complete. Refusing to run baseline tests."
  fi
  for ns in "${ALL_NAMESPACES[@]}"; do
    if [[ -z "${STATE_IDS[${ns}]+set}" ]]; then
      fail "Complete state is missing namespace ${ns}."
    fi
    if ! namespace_matches_record "${ns}"; then
      fail "Namespace ${ns} is missing or does not match the recorded Aegis identity."
    fi
  done
}
