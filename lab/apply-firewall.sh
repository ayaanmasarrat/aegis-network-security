#!/usr/bin/env bash
# Aegis Day 3 firewall installer.
# Loads firewall/aegis.nft only inside aeg-fw.
# Does not change host nftables, host interfaces, host routes, or host forwarding.
# Does not enable forwarding.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RULESET_FILE="${REPO_ROOT}/firewall/aegis.nft"
POLICY_LOAD_SUCCEEDED=0
INSTALL_OK=0

# shellcheck source=lab/common.sh
source "${SCRIPT_DIR}/common.sh"

on_apply_exit() {
  local rc=$?
  if [[ "${POLICY_LOAD_SUCCEEDED}" -eq 1 && "${INSTALL_OK}" -ne 1 ]]; then
    printf 'ERROR: The Aegis policy may remain installed in %s. Forwarding must remain disabled. Verified teardown and setup are required before retrying. The policy was not removed automatically.\n' "${NS_FW}" >&2
  fi
  exit "${rc}"
}

list_ns_interfaces() {
  local ns="$1"
  local links line iface
  local names=()

  links="$(inspect ip netns exec "${ns}" ip -o link show)"
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    iface="$(awk -F': ' '{ print $2 }' <<<"${line}")"
    iface="${iface%%@*}"
    names+=("${iface}")
  done <<<"${links}"

  printf '%s\n' "${names[@]}"
}

require_exact_interfaces() {
  local ns="$1"
  shift
  local expected=("$@")
  local actual expected_sorted

  actual="$(list_ns_interfaces "${ns}" | sort)"
  expected_sorted="$(printf '%s\n' "${expected[@]}" | sort)"
  if [[ "${actual}" != "${expected_sorted}" ]]; then
    fail "Namespace ${ns} interfaces do not match the expected topology."
  fi
}

require_ipv4_address() {
  local ns="$1"
  local iface="$2"
  local cidr="$3"
  local addrs

  addrs="$(inspect ip netns exec "${ns}" ip -4 -o addr show dev "${iface}")"
  if [[ "${addrs}" != *" ${cidr} "* && "${addrs}" != *" ${cidr}" ]]; then
    fail "Namespace ${ns} interface ${iface} is missing IPv4 address ${cidr}."
  fi
}

require_route_line() {
  local ns="$1"
  local needle="$2"
  local routes

  routes="$(inspect ip netns exec "${ns}" ip -4 route show table all)"
  if [[ "${routes}" != *"${needle}"* ]]; then
    fail "Namespace ${ns} is missing expected route containing: ${needle}"
  fi
}

require_no_upstream_routes() {
  local ns="$1"
  local ipv4_routes ipv6_routes line

  ipv4_routes="$(inspect ip netns exec "${ns}" ip -4 route show table all)"
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    if [[ "${line}" == default* || "${line}" == *" default "* || "${line}" == *" via "* ]]; then
      fail "Namespace ${ns} has an unexpected IPv4 upstream route: ${line}"
    fi
  done <<<"${ipv4_routes}"

  ipv6_routes="$(inspect ip netns exec "${ns}" ip -6 route show table all)"
  while IFS= read -r line; do
    [[ -z "${line}" ]] && continue
    if [[ "${line}" == default* || "${line}" == *" default "* || "${line}" == *" via "* ]]; then
      fail "Namespace ${ns} has an unexpected IPv6 upstream route: ${line}"
    fi
  done <<<"${ipv6_routes}"
}

require_complete_topology() {
  local ns

  require_exact_interfaces "${NS_EMP}" lo eth0
  require_exact_interfaces "${NS_SRV}" lo eth0
  require_exact_interfaces "${NS_GST}" lo eth0
  require_exact_interfaces "${NS_FW}" lo fw-emp fw-srv fw-gst

  require_ipv4_address "${NS_EMP}" eth0 "10.10.10.10/24"
  require_ipv4_address "${NS_SRV}" eth0 "10.10.20.10/24"
  require_ipv4_address "${NS_GST}" eth0 "10.10.30.10/24"
  require_ipv4_address "${NS_FW}" fw-emp "10.10.10.1/24"
  require_ipv4_address "${NS_FW}" fw-srv "10.10.20.1/24"
  require_ipv4_address "${NS_FW}" fw-gst "10.10.30.1/24"

  require_route_line "${NS_EMP}" "10.10.10.0/24"
  require_route_line "${NS_SRV}" "10.10.20.0/24"
  require_route_line "${NS_GST}" "10.10.30.0/24"
  require_route_line "${NS_EMP}" "default via 10.10.10.1"
  require_route_line "${NS_SRV}" "default via 10.10.20.1"
  require_route_line "${NS_GST}" "default via 10.10.30.1"
  require_route_line "${NS_FW}" "10.10.10.0/24"
  require_route_line "${NS_FW}" "10.10.20.0/24"
  require_route_line "${NS_FW}" "10.10.30.0/24"
  require_no_upstream_routes "${NS_FW}"

  for ns in "${ALL_NAMESPACES[@]}"; do
    require_forwarding_disabled "${ns}"
  done
}

fw_ruleset() {
  inspect ip netns exec "${NS_FW}" nft list ruleset
}

# Stateless listing omits packet counters so root-namespace comparison is not
# changed by unrelated host traffic.
host_ruleset() {
  inspect nft -s list ruleset
}

require_empty_fw_ruleset() {
  local ruleset
  ruleset="$(fw_ruleset)"
  if [[ -n "${ruleset//[$' \t\r\n']/}" ]]; then
    fail "Unexpected preexisting firewall rules in ${NS_FW}. Refusing to overwrite them."
  fi
}

verify_all_forwarding_disabled() {
  local ns
  for ns in "${ALL_NAMESPACES[@]}"; do
    require_forwarding_disabled "${ns}"
  done
}

# Parse nftables JSON with the Python standard library.
# Fail closed unless INPUT and FORWARD are base chains with policy drop on the
# expected hooks, and anti_spoof is a prerouting base chain at priority -300.
require_installed_aegis_chains() {
  local json

  json="$(inspect ip netns exec "${NS_FW}" nft -j list table inet aegis)"
  if [[ -z "${json//[$' \t\r\n']/}" ]]; then
    fail "Installed Aegis table JSON was empty."
  fi

  if ! python3 -c '
import json
import sys

def fail(message):
    sys.stderr.write("ERROR: " + message + "\n")
    sys.exit(1)

raw = sys.stdin.read()
if not raw.strip():
    fail("Installed Aegis table JSON was empty.")

try:
    data = json.loads(raw)
except json.JSONDecodeError:
    fail("Installed Aegis table JSON could not be parsed.")

if not isinstance(data, dict) or "nftables" not in data or not isinstance(data["nftables"], list):
    fail("Installed Aegis table JSON has an unexpected structure.")

chains = {}
for item in data["nftables"]:
    if not isinstance(item, dict):
        fail("Installed Aegis table JSON contains an unexpected entry.")
    if "chain" not in item:
        continue
    chain = item["chain"]
    if not isinstance(chain, dict):
        fail("Installed Aegis chain JSON is malformed.")
    if chain.get("family") != "inet" or chain.get("table") != "aegis":
        fail("Installed Aegis JSON contains a chain outside table inet aegis.")
    name = chain.get("name")
    if not isinstance(name, str) or not name:
        fail("Installed Aegis JSON contains a chain without a name.")
    if name in chains:
        fail("Installed Aegis JSON contains duplicate chain " + name + ".")
    chains[name] = chain

expected = {
    "anti_spoof": {"type": "filter", "hook": "prerouting", "policy": "accept", "prio": -300},
    "input": {"type": "filter", "hook": "input", "policy": "drop"},
    "forward": {"type": "filter", "hook": "forward", "policy": "drop"},
    "output": {"type": "filter", "hook": "output", "policy": "accept"},
}

if set(chains) != set(expected):
    fail("Installed Aegis table chains do not match the expected set.")

for name, want in expected.items():
    chain = chains[name]
    for key in ("type", "hook", "policy"):
        if chain.get(key) != want[key]:
            fail("Installed Aegis chain " + name + " has unexpected " + key + ".")
    if "prio" in want:
        prio = chain.get("prio")
        if prio != want["prio"] and prio != str(want["prio"]):
            fail("Installed Aegis chain " + name + " is not at priority -300.")
' <<<"${json}"; then
    fail "Installed Aegis chain verification failed."
  fi
}

main() {
  local host_before host_after loaded

  require_linux
  require_root
  require_commands uname ip cat awk basename sort sysctl readlink stat nft conntrack python3
  check_isolated_host
  require_recorded_lab_complete
  require_complete_topology

  if [[ ! -f "${RULESET_FILE}" ]]; then
    fail "Ruleset file is missing: ${RULESET_FILE}"
  fi

  host_before="$(host_ruleset)"
  require_empty_fw_ruleset

  log "Syntax-checking ${RULESET_FILE} inside ${NS_FW}..."
  if ! ip netns exec "${NS_FW}" nft -c -f "${RULESET_FILE}"; then
    fail "nftables syntax check failed. No rules were applied."
  fi

  log "Loading table inet aegis inside ${NS_FW}..."
  if ! ip netns exec "${NS_FW}" nft -f "${RULESET_FILE}"; then
    fail "Failed to load the Aegis firewall policy inside ${NS_FW}."
  fi
  POLICY_LOAD_SUCCEEDED=1

  loaded="$(inspect ip netns exec "${NS_FW}" nft list table inet aegis)"
  if [[ "${loaded}" != *"table inet aegis"* ]]; then
    fail "The Aegis table was not present in ${NS_FW} after loading."
  fi

  log "Installed Aegis table in ${NS_FW}:"
  printf '%s\n' "${loaded}"

  require_installed_aegis_chains

  log "Clearing stale connection tracking inside ${NS_FW} only..."
  if ! ip netns exec "${NS_FW}" conntrack -F; then
    fail "Failed to clear connection tracking inside ${NS_FW}."
  fi

  verify_all_forwarding_disabled

  host_after="$(host_ruleset)"
  if [[ "${host_after}" != "${host_before}" ]]; then
    fail "Host nftables ruleset changed. Aegis must modify only ${NS_FW}."
  fi

  INSTALL_OK=1
  log "Aegis firewall policy loaded in ${NS_FW}."
  log "IPv4 and IPv6 forwarding remain disabled."
  log "OUTPUT policy accept is an intentional MVP limitation."
}

trap on_apply_exit EXIT
main "$@"
