# Aegis security requirements

This document records the security requirements that the current Aegis lab actually implements or explicitly limits. Each requirement is mapped to firewall controls, runtime validation, and Day 5/Day 6 static or structural checks.

Day 7 documentation work did not rerun those checks. Status values use previously recorded evidence:

- **Verified runtime**: recorded Aegis VM runtime evidence from the day specified in that row. For Day 4 rows, this includes the 31/31 scenario record on the second and third runs. Those 31 scenarios are 28 traffic probes, 2 policy snapshot comparisons, and 1 IPv6 forwarding configuration check.
- **Verified static**: Day 6 Aegis VM analyzer recorded 28/28 eligible flows, 2/2 representative replies, and a clean structural report for the genuine fixture.
- **Verified offline tests**: Day 6 Aegis VM unit tests recorded 68/68.
- **Limitation**: an intentional or documented gap.
- **Untested runtime**: a scenario the current suite or later experiments have not confirmed.

Static analysis and runtime validation answer different questions. A matching static verdict means the exported policy decides that packet as expected. A runtime PASS means the isolated VM probe produced the expected allow or deny evidence.

Implemented isolation safeguards are distinct from individually verified negative safety tests. A safeguard may be present in the scripts even when a dedicated negative test for that safeguard was not recorded.

## How to read the maps

| Column | Meaning |
| --- | --- |
| Firewall control | Rule, chain, or lab safeguard that implements the requirement |
| Runtime validation | Recorded VM checks, including Day 4 flow IDs in `tests/expected_flows.json` and `docs/validation.md` |
| Static or structural check | Offline analyzer flow evaluation, reply evaluation, or `analyzer/checks.py` finding |

Runtime-only records `policy-snapshot-match`, `policy-snapshot-match-final`, and `ipv6-forwarding-disabled` are excluded from static flow evaluation and reported as `NOT ANALYZED`.

## Lab isolation requirements

These requirements protect the Windows host and the VM root namespace. They are lab safety requirements. They are not nftables zone rules.

| ID | Requirement | Firewall control | Runtime validation | Static or structural check | Status |
| --- | --- | --- | --- | --- | --- |
| SR-ISO-1 | Lab scripts run only on Linux, inside the isolated Ubuntu VM, with external VM networking disconnected. | Implemented safeguard: `lab/common.sh` isolation checks; setup and baseline fail closed on inspection failure | Day 2 user-reported procedure: external VM networking disconnected and administratively disabled. Day 7 did not reobserve the VM adapters | None. Isolation is a runtime lab property | Implemented safeguard. Verified runtime for the recorded Day 2 isolated-VM procedure. Dedicated negative tests for every isolation failure path were not individually recorded |
| SR-ISO-2 | Endpoint zones connect only through `aeg-fw`. `aeg-fw` has no upstream gateway and no default route. | Implemented safeguard: `lab/setup.sh` topology; architecture addressing | Topology checks before baseline, install, and Day 4 validation | Expected-flow topology records name the four namespaces and firewall interfaces | Verified runtime through Day 2 setup and baseline, and Day 4 preflight |
| SR-ISO-3 | IPv4 forwarding stays disabled except during authorized baseline or validation windows, then returns to disabled. | Implemented safeguard: namespace-scoped forwarding restore in baseline, installer, and validation cleanup | Day 2 baseline forwarding restore; Day 4 cleanup | None. Forwarding state is runtime configuration | Verified runtime. Day 4 runs reported forwarding restored to zero |
| SR-ISO-4 | The VM root ruleset stays unchanged by Aegis install and validation. | Implemented safeguard: installer and validation compare `nft -s list ruleset` in the root namespace | Day 3 load comparison; Day 4 before/after root comparison | None | Verified runtime on the recorded Day 3 and Day 4 runs |
| SR-ISO-5 | Teardown deletes only identity-verified namespaces and refuses to proceed while recorded processes remain. | Implemented safeguard: `/run/aegis/lab.state` identity record; `lab/teardown.sh` preflight | Day 3 automation: teardown refused while a sleep process ran in `aeg-srv` | None | Implemented safeguard. Verified runtime for that Day 3 negative safety test. `SIGKILL` cannot be handled by cleanup traps |

## Firewall policy requirements

Policy source: `firewall/aegis.nft`. Installed snapshot: `firewall/aegis.approved.txt`, SHA-256 `9a7e74299ce21dadfaa7554e1d94d36e89f3de11110c9b50ada4c99d0f0d921d`.

| ID | Requirement | Firewall control | Runtime validation | Static or structural check | Status |
| --- | --- | --- | --- | --- | --- |
| SR-POL-1 | INPUT and FORWARD use default-drop policy. | `chain input` and `chain forward` `policy drop` | Deny probes exercised the explicit counted drop rules `input-default-drop` and `fwd-default-drop`. Installer JSON verification and approved-snapshot comparison established the base-chain default-drop policies. Traffic probes did not independently exercise the chain's implicit policy drop | Structural default-policy check, even when a final explicit drop exists | Verified runtime for installer and snapshot evidence of default-drop policy, and verified static. Counted explicit drops were exercised by Day 4 deny probes |
| SR-POL-2 | The installed `aeg-fw` stateless ruleset matches the human-approved snapshot before and after testing. | Snapshot comparison in `tests/validate-firewall.sh` | `policy-snapshot-match`, `policy-snapshot-match-final` | Runtime-only; analyzer reports `NOT ANALYZED` | Verified runtime on Day 4 |
| SR-POL-3 | Employee may open TCP/443 to the server as a new connection with an initiating SYN. | `fwd-allow-443` with interfaces, addresses, port, `ct state new`, and the tested SYN flags expression | `emp-srv-tcp-443`, `emp-srv-tcp-443-final` | Eligible flow evaluation; structural TCP/443 constraint check | Verified runtime and verified static |
| SR-POL-4 | Established return traffic for that allowed session is accepted. | `fwd-allow-established` | Positive `fwd-allow-established` delta during the TCP/443 application exchange | Two representative reply packets for flows that record `established_counter` | Verified runtime and verified static |
| SR-POL-5 | Employee TCP/22 to the server is denied. | `fwd-deny-22` | `emp-srv-tcp-22` | Eligible flow evaluation; counted drop retained as INFO | Verified runtime and verified static |
| SR-POL-6 | Other employee-to-server ports and UDP/443 are denied. | `fwd-default-drop` | `emp-srv-tcp-8080`, `emp-srv-udp-443` | Eligible flow evaluation | Verified runtime on Day 4 runs 2 and 3, and verified static. The first Day 4 run recorded ERROR on `emp-srv-udp-443` |
| SR-POL-7 | Employee-to-guest TCP/443 is denied. | `fwd-default-drop` | `emp-gst-tcp-443` | Eligible flow evaluation | Verified runtime and verified static |
| SR-POL-8 | Guest forwarded traffic is denied. | `fwd-deny-guest` | `gst-srv-tcp-443`, `gst-emp-tcp-443`, `gst-srv-icmp` | Eligible flow evaluation | Verified runtime and verified static |
| SR-POL-9 | Server-initiated forwarded traffic is denied, including traffic sourced from port 443. | `fwd-deny-server` | `srv-emp-tcp-443`, `srv-gst-tcp-443`, `srv-emp-tcp-sport-443` | Eligible flow evaluation | Verified runtime and verified static |
| SR-POL-10 | Each endpoint may ping only its own firewall gateway. | `input-allow-icmp-emp`, `input-allow-icmp-srv`, `input-allow-icmp-gst` | `emp-own-gateway-icmp`, `srv-own-gateway-icmp`, `gst-own-gateway-icmp` | Eligible flow evaluation; structural own-gateway ICMP accept check | Verified runtime and verified static |
| SR-POL-11 | An endpoint ping to another zone's gateway is denied. | `input-default-drop` | `emp-srv-gateway-icmp`, `emp-gst-gateway-icmp`, `srv-emp-gateway-icmp`, `srv-gst-gateway-icmp`, `gst-emp-gateway-icmp`, `gst-srv-gateway-icmp` | Eligible flow evaluation of those six flow IDs | Verified runtime and verified static |
| SR-POL-12 | Inter-zone ICMP is denied. | `fwd-default-drop`, `fwd-deny-guest` | `emp-srv-icmp`, `gst-srv-icmp` | Eligible flow evaluation | Verified runtime and verified static |
| SR-POL-13 | Unsolicited TCP to the firewall is denied. | `input-default-drop` | `emp-fw-local-tcp`, `srv-fw-local-tcp`, `gst-fw-local-tcp` | Eligible flow evaluation | Verified runtime and verified static |
| SR-POL-14 | IPv4 packets whose source address does not match the arriving zone are dropped before later processing. | `spoof-deny-emp`, `spoof-deny-srv`, `spoof-deny-gst` on PREROUTING priority `-300` | Implemented runtime spoof probes originated only from the employee zone: `emp-spoof-foreign-source`, `emp-spoof-unused-same-subnet` | Eligible flow evaluation of those two employee spoof flows; structural anti-spoof checks for employee, server, and guest; PREROUTING bypass checks | Verified runtime for the two employee spoof probes. Verified static for those two flows and for structural checks covering all three zones. Runtime probes for server and guest spoofed sources are not in the Day 4 matrix |
| SR-POL-15 | Anti-spoofing runs before connection tracking. | PREROUTING priority `-300`, which is below conntrack priority `-200` | Indirect: employee spoof probes must increment `spoof-deny-emp` | Structural priority and PREROUTING-accept safety checks | Verified static. Runtime evidence is the employee spoof-counter tests |
| SR-POL-16 | IPv6 is dropped in INPUT and FORWARD before IPv6-matching accepts. | `input-deny-ipv6`, `fwd-deny-ipv6` | `ipv6-to-firewall` requires a positive `input-deny-ipv6` delta when the optional probe runs | Eligible flow evaluation of `ipv6-to-firewall`; structural IPv6 order check for INPUT and FORWARD | Verified runtime for INPUT filtering on the recorded Day 4 runs. Verified static for `ipv6-to-firewall` and for the structural IPv6 order check. FORWARD IPv6 drop is in policy and structural checks. Forwarded IPv6 packets were not used as runtime evidence |
| SR-POL-17 | IPv6 forwarding remains disabled in every Aegis namespace. | Namespace IPv6 forwarding configuration | `ipv6-forwarding-disabled` configuration inspection | Runtime-only; analyzer reports `NOT ANALYZED` | Verified runtime by Day 4 configuration inspection |
| SR-POL-18 | Loopback INPUT is allowed only as a constrained exception. | `input-allow-lo` | No dedicated Day 4 loopback traffic probe | Structural loopback-accept check | Verified static. Runtime loopback traffic was not a Day 4 matrix item |
| SR-POL-19 | Invalid connection-tracking state is dropped. | `input-deny-invalid`, `fwd-deny-invalid` | No dedicated invalid-state probe in the Day 4 matrix | The analyzer parses `ct state invalid`. It does not require the presence of either invalid-state drop rule through a dedicated structural check | Present in policy. Dedicated runtime invalid-state probes remain unimplemented. Claude independently confirmed, in a scratch-environment review, that removing either invalid-state drop rule separately from a copied configuration still produces a clean analyzer report with exit code 0. That observation is Claude scratch-environment evidence |
| SR-POL-20 | Accept rules stay within authorized traffic: constrained loopback, established/related, own-gateway ICMP, or employee-to-server TCP/443. | The accept rules listed above | Positive and negative Day 4 probes | Structural accept-rule and TCP/443 checks | Verified runtime for the recorded Day 4 matrix and verified static for the genuine fixture |
| SR-POL-21 | Counted explicit drops may remain for visibility after a default-drop policy. | `input-default-drop`, `fwd-deny-22`, `fwd-deny-guest`, `fwd-deny-server`, `fwd-default-drop`, `fwd-deny-invalid` | Named counter deltas on deny tests that hit those counted rules | Day 6 reported eight informational structural findings. Six of those eight concern the counted explicit drops listed here. The other two concern default-accept OUTPUT and PREROUTING policies | Verified static |

## Analyzer and reporting requirements

| ID | Requirement | Firewall control | Runtime validation | Static or structural check | Status |
| --- | --- | --- | --- | --- | --- |
| SR-AN-1 | Offline analysis uses the genuine VM-derived fixture and the expected-flow file. | Fixture SHA-256 `259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368` | Day 4 writes a read-only nftables JSON export | `python3 -m analyzer.main` default inputs | Verified static on Day 5 and Day 6 |
| SR-AN-2 | Eligible flows match expected verdict and deciding rule. | Installed policy as exported | Day 4 traffic probes are the runtime counterpart for eligible flows | 28 eligible flows | Verified static: 28/28 |
| SR-AN-3 | Representative TCP replies match the established-accept rule. | `fwd-allow-established` | Established counter delta on TCP/443 | Two reply packets | Verified static: 2/2 |
| SR-AN-4 | Unsupported or unresolved semantics make the report incomplete. | Analyzer parser and evaluator | None | Exit code 2; unit tests for jumps, extra tables, named sets, and related cases | Verified offline tests |
| SR-AN-5 | Mutation tests exercise weakened copies. They do not modify the genuine fixture or load a live weakened policy. | Test helpers copy fixture JSON in memory | None | Day 6 unit tests | Verified offline tests: 68/68. Weakened-policy runtime experiments remain pending |
| SR-AN-6 | JSON report output refuses to overwrite protected inputs, an existing destination, or a symbolic link. | `analyzer/main.py` exclusive write | None | Unit tests for overwrite refusal | Verified offline tests |

## Verified requirements

The following groups have recorded Aegis VM evidence:

- Lab isolation procedure, namespace topology, forwarding restore, and root-ruleset comparison, from Day 2 through Day 4 VM work. Implemented isolation safeguards are broader than the individually recorded negative safety tests.
- Day 4 runtime matrix: 31/31 on the second and third runs. Those 31 scenarios are 28 traffic probes, 2 policy snapshot comparisons, and 1 IPv6 forwarding configuration check. The traffic probes include employee TCP/443 allow, listed denies, own-gateway ICMP, employee spoof probes, and IPv6 INPUT filtering.
- Day 6 offline analyzer: 28/28 eligible flows, 2/2 replies, three runtime-only exclusions, zero flow/reply/structural violations, weaknesses, or unknowns, eight informational findings, exit code 0
- Day 6 offline unit tests: 68/68

Day 3 manual traffic checks and Day 3 automation safety checks remain earlier supporting evidence. They are distinct from the Day 4 31-scenario suite.

## Limitations

- OUTPUT policy accept is an intentional MVP limitation. The analyzer reports it as INFO.
- PREROUTING policy accept is intentional. Anti-spoofing uses explicit drop rules.
- Temporary Python services are lab probes. They are not real SSH or TLS servers.
- The first Day 4 run recorded one ERROR because the employee-to-server UDP/443 probe subprocess exceeded its deadline. The exact cause was not confirmed.
- IPv6 neighbor discovery may be blocked before an echo request is transmitted. Runtime IPv6 INPUT evidence therefore depends on a positive `input-deny-ipv6` counter delta.
- IPv6 forwarding evidence is configuration inspection.
- The analyzer covers a documented nftables subset. `covers()` is bounded. Multi-rule shadowing and cross-chain unreachability are not reported.
- The analyzer parses `ct state invalid`, but it does not require either invalid-state drop rule through a dedicated structural check. Claude's scratch-environment review recorded that limitation. Dedicated runtime invalid-state probes remain unimplemented.
- A clean analyzer report is evidence about the exported subset and the recorded expected flows.
- `docs/learning-log.md` and `AI-USAGE.md` are absent from this working copy.

## Untested runtime scenarios

These items remain outside confirmed runtime evidence:

- Day 4 Ctrl+C interruption verification. A test was attempted. Execution and separate evidence were not confirmed.
- Live-connection anti-spoofing. Implemented spoof tests use new probes with unused or mismatched source addresses from the employee zone.
- Weakened-policy runtime experiments. Offline mutation tests do not replace a live weakened-policy run.
- Dedicated runtime probes for server-zone and guest-zone spoofed sources.
- Dedicated runtime probes for invalid connection-tracking state.
- Dedicated runtime loopback traffic tests.
- Forwarded IPv6 packet tests. FORWARD IPv6 drop is installed and structurally checked. Runtime evidence used configuration inspection for forwarding state.
- `SIGKILL` recovery. Cleanup traps cannot handle `SIGKILL`. Recovery steps are documented in `docs/validation.md`.
- Dedicated negative tests for every implemented isolation failure path.

## Evidence locations

- Runtime methodology and Day 4 results: [validation.md](validation.md)
- Analyzer semantics and Day 5/Day 6 results: [analyzer.md](analyzer.md)
- Historical milestone record: [../PROJECT_STATUS.md](../PROJECT_STATUS.md)
- Short demonstration path: [demo.md](demo.md)
