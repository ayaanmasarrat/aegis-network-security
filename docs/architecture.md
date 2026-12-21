# Aegis architecture (Day 2)

This document describes the isolated lab topology used by Aegis. Day 2 covers namespace wiring and a controlled forwarding baseline. nftables policy and the Python analyzer are out of scope for this milestone.

## Purpose

Aegis is a small, isolated network lab. Three endpoint zones connect only through a firewall namespace. The lab is meant to run inside an Ubuntu 24.04 LTS VirtualBox VM on a Windows host. Scripts refuse to run anywhere except Linux and must not change Windows host networking or the VM's own host-namespace interfaces, routes, forwarding, or firewall.

## Isolation rules

- No external connections.
- No upstream gateway on `aeg-fw`.
- No default route in the firewall namespace.
- No host-network or global firewall changes.
- IPv4 forwarding is disabled by default in every namespace.
- IPv6 forwarding is disabled.
- Setup and baseline tests fail closed if a VM external interface is connected, if a non-loopback host address exists, or if any IPv4 or IPv6 route outside loopback exists in any host routing table.
- If a network inspection command fails, the scripts abort instead of assuming isolation.

Disabling IP forwarding prevents inter-endpoint routing. It is not a firewall security policy. With forwarding disabled, an endpoint may still reach the firewall's own interface addresses in other zones, because those addresses are local to `aeg-fw` and do not need to be forwarded.

## Namespaces and addresses

| Role | Namespace | Interface | Address | Default gateway |
| --- | --- | --- | --- | --- |
| Employee | `aeg-emp` | `eth0` | `10.10.10.10/24` | `10.10.10.1` |
| Server | `aeg-srv` | `eth0` | `10.10.20.10/24` | `10.10.20.1` |
| Guest | `aeg-gst` | `eth0` | `10.10.30.10/24` | `10.10.30.1` |
| Firewall | `aeg-fw` | `fw-emp` | `10.10.10.1/24` | none |
| Firewall | `aeg-fw` | `fw-srv` | `10.10.20.1/24` | none |
| Firewall | `aeg-fw` | `fw-gst` | `10.10.30.1/24` | none |

## Topology

Three virtual Ethernet pairs are created directly inside their namespaces. Neither end is created as a temporary host-namespace interface:

```text
aeg-emp:eth0  10.10.10.10/24 ---- fw-emp  10.10.10.1/24 :aeg-fw
aeg-srv:eth0  10.10.20.10/24 ---- fw-srv  10.10.20.1/24 :aeg-fw
aeg-gst:eth0  10.10.30.10/24 ---- fw-gst  10.10.30.1/24 :aeg-fw
```

The setup command for each pair is equivalent to:

```text
ip link add eth0 netns <endpoint> type veth peer name <fw-end> netns aeg-fw
```

Loopback and data interfaces are brought up in each namespace. Endpoint namespaces receive a default route through the matching firewall address. The firewall namespace does not receive a default route.

## Ownership record

Setup writes a root-controlled record at `/run/aegis/lab.state`:

- directory mode `0700`, owned by root
- file mode `0600`, owned by root
- marker `AEGIS_LAB_V2`
- `status=partial` or `status=complete`
- each created namespace name and its kernel identity, such as `net:[4026533001]`

Teardown and baseline refuse to proceed if that record is missing, not root-controlled, or otherwise uncertain. Teardown deletes a namespace only when the live identity still matches the record. Names alone are not treated as proof of ownership.

If cleanup cannot remove every recorded resource, the ownership record is preserved.

## Forwarding model

By default, packets can reach a local gateway and cannot be routed from one endpoint to another. That is the idle routing state, not a security policy.

`tests/baseline.sh` is the only Day 2 path that may enable IPv4 forwarding, and only inside `aeg-fw`. The script requires `status=complete`, validates topology, then:

1. Confirms local gateway reachability with 3/3 ping replies.
2. Confirms expected 3/3 packet loss between endpoints while forwarding is disabled.
3. Aborts before enabling forwarding if any preliminary check fails.
4. Enables IPv4 forwarding temporarily inside `aeg-fw`.
5. Runs routing sanity checks:
   - employee to server
   - guest to server
   - guest to employee
6. Restores IPv4 forwarding to disabled and verifies that restore.

Guest-to-employee connectivity with forwarding enabled is a routing sanity check. It is not an approved security policy.

No nftables rules are applied in this milestone. Cleanup traps handle `EXIT`, `SIGINT`, and `SIGTERM`. `SIGKILL` cannot be handled by cleanup traps. If a test is killed with `SIGKILL`, forwarding in `aeg-fw` must be checked by hand.

## Scripts

| File | Role |
| --- | --- |
| `lab/common.sh` | Shared Linux, root, inspection, isolation, identity, state, and forwarding helpers. |
| `lab/setup.sh` | Check isolation and name conflicts; create namespaces and in-namespace veth pairs; record identities; keep forwarding disabled; preserve state if cleanup is incomplete. |
| `lab/teardown.sh` | Delete only identity-verified namespaces from the root-controlled state record. |
| `tests/baseline.sh` | Require a complete lab; validate topology; run ping checks; restore forwarding even on failure, interrupt, or terminate. |

## User-reported Ubuntu 24.04.5 LTS results

The user reported the following results from Ubuntu 24.04.5 LTS. These statements record only what the user reported. They do not add packet counts, ping counts, command output, or timestamps.

Automated results reported by the user:

- All four Bash scripts passed syntax validation.
- External VM networking was disconnected and administratively disabled during testing.
- Automated setup successfully created four namespaces and three veth pairs.
- All baseline connectivity checks passed.
- IPv4 forwarding was independently verified as disabled after testing.
- Automated teardown successfully removed all four namespaces, associated veth interfaces, and the `/run/aegis` state directory.

Manual observation reported by the user:

- Manual packet inspection demonstrated ICMP traffic entering and exiting the firewall namespace.

These user-reported results are distinct from the earlier Day 2 manual ping and TCPDump observations recorded in `PROJECT_STATUS.md`. The packet-inspection statement above is a manual observation. The syntax, setup, baseline, forwarding, and teardown statements are automated results reported by the user.

## Baseline versus later work

The Day 2 networking baseline is complete: namespaces, veth pairs, addressing, routes, controlled forwarding checks, and teardown. Firewall policy enforcement, nftables rules, and the Python analyzer are unimplemented.

## Out of scope for Day 2

- nftables policy
- Python traffic analyzer
- Firewall policy enforcement

## Safe test sequence (Ubuntu VM only)

Run these only after the VM network adapters are disconnected and the scripts have been copied into the VM. Do not run them on the Windows host.

1. Confirm the VM has no connected external interface, no non-loopback host address, and no external IPv4 or IPv6 route in any table.
2. `sudo bash lab/setup.sh`
3. `sudo bash tests/baseline.sh`
4. `sudo bash lab/teardown.sh`
5. Record actual results in `PROJECT_STATUS.md`. Do not treat manual observations as automated script-test evidence.
