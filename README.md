# Aegis

Aegis is an isolated network-lab project for learning and demonstrating segmented routing. Three endpoint zones connect only through a firewall namespace. The current milestone is a verified networking baseline. Firewall policy enforcement and the Python analyzer are not implemented.

## Purpose

Aegis models a small internal network with employee, server, and guest zones. The lab is used to show how namespace isolation, addressing, routing, and forwarding behave before any security policy is applied. Disabled IP forwarding prevents inter-endpoint routing. That idle routing state is not a firewall security policy.

## Architecture

The lab uses four Linux network namespaces:

| Role | Namespace | Interface | Address | Default gateway |
| --- | --- | --- | --- | --- |
| Employee | `aeg-emp` | `eth0` | `10.10.10.10/24` | `10.10.10.1` |
| Server | `aeg-srv` | `eth0` | `10.10.20.10/24` | `10.10.20.1` |
| Guest | `aeg-gst` | `eth0` | `10.10.30.10/24` | `10.10.30.1` |
| Firewall | `aeg-fw` | `fw-emp` | `10.10.10.1/24` | none |
| Firewall | `aeg-fw` | `fw-srv` | `10.10.20.1/24` | none |
| Firewall | `aeg-fw` | `fw-gst` | `10.10.30.1/24` | none |

Three veth pairs are created directly inside the namespaces:

```text
aeg-emp:eth0  ----  fw-emp:aeg-fw
aeg-srv:eth0  ----  fw-srv:aeg-fw
aeg-gst:eth0  ----  fw-gst:aeg-fw
```

`aeg-fw` has no upstream gateway and no default route. Details are in `docs/architecture.md`.

## Technology stack

Current Day 2 baseline:

- Ubuntu 24.04 LTS in an isolated VirtualBox VM
- Linux network namespaces and veth pairs
- Bash, `iproute2`, `sysctl`, and ping
- Manual packet inspection with tools such as TCPDump

Planned later, and not yet implemented:

- nftables firewall policy
- Python analyzer, JSON output, and Pytest
- Optional later presentation work only after core functionality exists

## Current verified results

These statements use only previously recorded manual observations and user-reported Ubuntu 24.04.5 LTS results. Manual observations are distinct from automated script results.

Manual observations:

- Manual network construction of the namespace lab was completed.
- Endpoint-to-gateway ping tests for employee, server, and guest each succeeded: 3/3 packets, 0% loss.
- Employee-to-server was unreachable with no route. After default routes were configured and forwarding was left disabled, employee-to-server lost 3/3 packets.
- After temporary IPv4 forwarding, employee-to-server, guest-to-server, and guest-to-employee each succeeded: 3/3 packets, 0% loss.
- TCPDump in `aeg-fw` captured four ICMP events for an employee-to-server exchange: `fw-emp` IN request, `fw-srv` OUT request, `fw-srv` IN reply, `fw-emp` OUT reply. The filter received four packets and the kernel dropped zero.
- Manual packet inspection demonstrated ICMP traffic entering and exiting the firewall namespace.

User-reported automated results from Ubuntu 24.04.5 LTS:

- All four Bash scripts passed syntax validation.
- External VM networking was disconnected and administratively disabled during testing.
- Automated setup successfully created four namespaces and three veth pairs.
- All baseline connectivity checks passed.
- IPv4 forwarding was independently verified as disabled after testing.
- Automated teardown successfully removed all four namespaces, associated veth interfaces, and the `/run/aegis` state directory.

The networking baseline is complete for Day 2. Firewall policies and the Python analyzer remain unimplemented. Guest-to-employee success with forwarding enabled was a routing sanity check, not an approved security policy.

## Isolated VM requirements

Run lab scripts only inside the isolated Ubuntu VM. Do not run them on the Windows host.

- Disconnect and administratively disable external VM networking during testing.
- Confirm there is no connected external interface, no non-loopback host address, and no external IPv4 or IPv6 route.
- Do not change host-network or global firewall settings.
- Use this sequence from the repository root:

```text
sudo bash lab/setup.sh
sudo bash tests/baseline.sh
sudo bash lab/teardown.sh
```

## Future milestones

- nftables firewall policy enforcement
- Python traffic analyzer
- Additional documentation required by the project plan, including security requirements and a learning log

See `PROJECT_STATUS.md` for current status and `docs/ai-contributions.md` for AI assistance notes.
