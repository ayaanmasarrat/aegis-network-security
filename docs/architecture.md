# Aegis architecture

This document describes the isolated lab topology used by Aegis. Day 2 covers namespace wiring and a controlled forwarding baseline. Day 3 adds an nftables policy loaded only in `aeg-fw`. Day 4 adds a runtime validation suite. The normal Day 4 validation milestone is complete. Day 5 Session 1 adds an offline static flow evaluator. Day 6 adds bounded structural risk checks. Day 6 Ubuntu verification is complete. Day 7 adds a GitHub-renderable topology diagram. Historical results below are unchanged.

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

```mermaid
flowchart LR
    emp["Employee aeg-emp<br/>eth0 10.10.10.10/24"]
    gst["Guest aeg-gst<br/>eth0 10.10.30.10/24"]
    srv["Server aeg-srv<br/>eth0 10.10.20.10/24"]

    subgraph fw["Firewall aeg-fw"]
        fwemp["fw-emp<br/>10.10.10.1/24"]
        fwgst["fw-gst<br/>10.10.30.1/24"]
        fwsrv["fw-srv<br/>10.10.20.1/24"]
        policy["table inet aegis"]
    end

    emp ---|"veth"| fwemp
    gst ---|"veth"| fwgst
    srv ---|"veth"| fwsrv
    fwemp --- policy
    fwgst --- policy
    fwsrv --- policy
```

Inter-zone policy after the firewall is loaded. Every path below is forwarded through `aeg-fw`. Established or related return traffic is accepted by FORWARD after IPv6 and invalid-state drops.

| Direction | New traffic | Established/related |
| --- | --- | --- |
| Employee to server | TCP/443 allowed only as a new connection with an initiating SYN. Other new traffic is denied. | Allowed |
| Employee to guest | Denied | Allowed |
| Guest to server | Denied | Allowed |
| Guest to employee | Denied | Allowed |
| Server to employee | Denied | Allowed |
| Server to guest | Denied | Allowed |

Each endpoint may ping its own firewall gateway. Requirement mapping is in `docs/security-requirements.md`.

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

Teardown and baseline refuse to proceed if that record is missing, not root-controlled, or otherwise uncertain. Teardown first inspects every recorded existing namespace, verifies identities, and checks `ip netns pids`. If any process is running or inspection fails, teardown aborts before deleting anything and preserves the ownership record. Teardown then deletes a namespace only when the live identity still matches the record. Names alone are not treated as proof of ownership. Teardown does not automatically kill processes.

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

`tests/baseline.sh` refuses to run if a firewall policy is already loaded in `aeg-fw`. Cleanup traps handle `EXIT`, `SIGINT`, and `SIGTERM`. `SIGKILL` cannot be handled by cleanup traps. If a test is killed with `SIGKILL`, forwarding in `aeg-fw` must be checked by hand.

## Day 3 firewall policy

`firewall/aegis.nft` uses `table inet aegis` and is loaded only inside `aeg-fw` by `lab/apply-firewall.sh`.

- `anti_spoof` PREROUTING: priority `-300`, policy accept. Count and drop IPv4 source-address mismatches on `fw-emp`, `fw-srv`, and `fw-gst`.
- INPUT: default drop. Count and drop IPv6 and invalid packets. Permit loopback, established/related traffic, and ICMP echo requests only from each endpoint to its own gateway, with counters on those accept rules.
- FORWARD: default drop. Count and drop IPv6 and invalid packets. Accept established/related traffic. Allow employee-to-server TCP/443 only with the tested flags expression `tcp flags & (fin | syn | rst | ack) == syn`. Counted drops cover employee-to-server TCP/22, guest traffic, server-initiated traffic, and remaining traffic.
- OUTPUT: policy accept. This is an intentional MVP limitation.

The installer reuses isolation and namespace-ownership checks, requires a complete topology and disabled forwarding, syntax-checks before applying, refuses unexpected preexisting `aeg-fw` rules, never uses `flush ruleset`, displays the installed Aegis table, verifies installed base chains from nftables JSON, clears connection tracking only inside `aeg-fw` after a successful load, compares the root ruleset with `nft -s list ruleset`, and verifies that forwarding remains disabled. If an error occurs after a successful load, the installer reports that the policy may remain installed, forwarding must remain disabled, and verified teardown and setup are required before retrying. The installer does not remove the policy automatically and does not enable forwarding. Counted rules carry short unique comments such as `fwd-allow-443` and `input-default-drop`.

## Scripts

| File | Role |
| --- | --- |
| `lab/common.sh` | Shared Linux, root, inspection, isolation, identity, state, forwarding, topology, idle-namespace, and stateless-ruleset helpers. Namespace presence recognizes both plain names and `ip netns list` lines that include an assigned ID. |
| `lab/setup.sh` | Check isolation and name conflicts; create namespaces and in-namespace veth pairs; record identities; keep forwarding disabled; preserve state if cleanup is incomplete. |
| `lab/teardown.sh` | Preflight recorded namespaces, identities, and processes; then delete only identity-verified namespaces from the root-controlled state record. |
| `tests/baseline.sh` | Require a complete lab; refuse a loaded firewall policy; validate topology; run ping checks; restore forwarding even on failure, interrupt, or terminate. |
| `lab/apply-firewall.sh` | Verify isolation, ownership, topology, and disabled forwarding; syntax-check and load `firewall/aegis.nft` inside `aeg-fw` only; verify installed chains from JSON. |
| `firewall/aegis.nft` | Day 3 nftables policy for `table inet aegis`. |
| `tests/validate-firewall.sh` | Day 4 safety wrapper. Requires the approved snapshot, isolation, identity, topology, idle namespaces, and disabled forwarding before starting the Python engine. |
| `tests/firewall_validation.py` | Day 4 runtime validation engine. Keeps the main process in the VM root namespace and runs probes through `ip netns exec`. |
| `tests/expected_flows.json` | Declarative expected traffic flows for Day 4 and later analyzer reuse. |
| `docs/validation.md` | Day 4 methodology, usage, evidence, recovery, and limitations. |
| `analyzer/parser.py` | Day 5 Session 1 nftables JSON and expected-flow reader. |
| `analyzer/model.py` | Shared rule model, three-valued matching, and bounded `covers()`. |
| `analyzer/evaluator.py` | Day 5 packet builder and chain walker. |
| `analyzer/checks.py` | Day 6 bounded structural risk checks. |
| `analyzer/main.py` | Command-line runner, terminal report, and JSON report. |
| `tests/fixtures/nftables-ruleset.json` | Genuine VM-derived nftables JSON fixture for offline analysis. |
| `tests/test_analyzer.py` | Offline unit tests, including Day 6 mutation tests against copied configurations. |
| `docs/analyzer.md` | Analyzer usage, semantics, evidence, and limitations. |

## Ubuntu 24.04.5 LTS results

I recorded the following results from Ubuntu 24.04.5 LTS. These statements record only those results. They do not add packet counts, ping counts, command output, or timestamps.

Automated results from that Ubuntu run:

- All four Bash scripts passed syntax validation.
- External VM networking was disconnected and administratively disabled during testing.
- Automated setup successfully created four namespaces and three veth pairs.
- All baseline connectivity checks passed.
- IPv4 forwarding was independently verified as disabled after testing.
- Automated teardown successfully removed all four namespaces, associated veth interfaces, and the `/run/aegis` state directory.

Manual observation:

- Manual packet inspection demonstrated ICMP traffic entering and exiting the firewall namespace.

These recorded results are distinct from the earlier Day 2 manual ping and TCPDump observations recorded in `PROJECT_STATUS.md`. The packet-inspection statement above is a manual observation. The syntax, setup, baseline, forwarding, and teardown statements are automated results from that Ubuntu run.

## Day 3 manual results

These Day 3 results are from my manual traffic validation. They are manual traffic-validation results. They are distinct from the later automation lifecycle and safety-check results.

- Day 3 baseline passed.
- Complete nftables syntax validation passed.
- Policy loaded successfully, with the VM root ruleset unchanged in the before/after comparison.
- The tested TCP flags expression was successfully syntax-checked, installed, and validated in Ubuntu.
- Employee TCP/443 succeeded twice.
- Employee TCP/22 and guest TCP/443 timed out with active listeners confirmed during initial testing.
- Final FORWARD counters: 2 new TCP/443 packets accepted, 22 established/related packets accepted, 13 TCP/22 packets dropped, 4 guest packets dropped.
- Packet capture showed five incoming TCP SYN packets on `fw-emp` and no observed matching outgoing packets on `fw-srv`.
- Forwarding restored to 0.
- Test listeners expired during later capture testing.
- The manual lab was successfully torn down and all four namespaces were removed.
- The manual ruleset, the active ruleset with counters, and the packet capture were preserved in the Ubuntu VM.

## Day 3 automation lifecycle and safety-check results

I recorded these results from the isolated Ubuntu 24.04.5 LTS VM. They are automation lifecycle and safety-check results. They are distinct from the earlier Day 3 manual traffic validation. They are not comprehensive automated traffic-validation results. No packet counts, ping counts, command output, SHA-256 values, file names, or runtime timestamps were added beyond these statements.

- All six transferred files passed SHA-256 integrity verification.
- Revised networking baseline completed successfully.
- Automated firewall installer successfully syntax-checked, loaded, and structurally verified the policy.
- Rule comments were present in the installed ruleset.
- Connection tracking was cleared within `aeg-fw`.
- The baseline guard correctly refused execution after firewall installation.
- Duplicate firewall installation was correctly refused.
- IPv4 forwarding was independently confirmed at 0.
- Teardown correctly refused while a temporary sleep process was running inside `aeg-srv`.
- After that process exited, teardown successfully removed all four namespaces.
- The external interface remained administratively disabled.
- Manual Day 3 evidence remains preserved inside the VM.

## Baseline versus later work

The Day 2 networking baseline is complete. Day 3 automation lifecycle and safety checks succeeded in the isolated Ubuntu VM. The normal Day 4 validation milestone is complete. Day 5 Session 1 static flow evaluation and offline unit testing succeeded in the isolated Ubuntu VM. Day 6 structural analysis, reporting, and offline unit testing succeeded in the isolated Ubuntu VM. Interruption verification, live-connection anti-spoofing, and weakened-policy runtime experiments remain pending.

## Day 4 validation

`tests/validate-firewall.sh` and `tests/firewall_validation.py` perform runtime policy checks after the Day 3 installer has loaded the firewall. Before enabling forwarding, the wrapper requires the complete `aeg-fw` stateless ruleset to match the human-reviewed snapshot `firewall/aegis.approved.txt`. That snapshot is not generated automatically.

The engine records expected and observed outcomes, named counter values, selected filtered packet captures, and cleanup status. Direct suite invocation still performs the required preflight. Details are in `docs/validation.md`.

I conducted these Day 4 validation runs in the isolated Aegis Ubuntu VM. They are actual Aegis VM evidence. Claude scratch-environment results are not Aegis VM evidence. Raw VM evidence remains in the original validation directories and has not been transferred into the Windows repository.

- All nine transferred implementation files passed SHA-256 integrity verification inside Ubuntu.
- The revised setup, baseline, and firewall installer succeeded.
- The human-approved stateless firewall ruleset was established in the actual VM.
- Approved snapshot size: 1,873 bytes.
- Approved snapshot SHA-256: `9a7e74299ce21dadfaa7554e1d94d36e89f3de11110c9b50ada4c99d0f0d921d`.
- Initial validation run: 30 PASS, 0 FAIL, 1 ERROR, 0 SKIP. The employee-to-server UDP/443 probe subprocess exceeded its deadline. The exact cause was not confirmed.
- Second validation run: 31 PASS, 0 FAIL, 0 ERROR, 0 SKIP.
- Third validation run: 31 PASS, 0 FAIL, 0 ERROR, 0 SKIP.
- No implementation or firewall policy changes were made between these runs.
- All three runs reported successful cleanup, with IPv4 forwarding restored to zero.
- Final approved policy comparisons and VM root firewall comparisons succeeded.
- IPv4 anti-spoofing tests and IPv6 runtime INPUT filtering passed.
- IPv6 forwarding was verified through configuration inspection, not forwarded IPv6 traffic.
- Final teardown succeeded, all four namespaces were removed, and the external adapter remained administratively down.
- A Ctrl+C interruption test was attempted, but its execution and separate evidence were not confirmed.

The approved snapshot was reconstructed on Windows and matched the exact original VM SHA-256 checksum and byte count.

## Day 5 Session 1 static flow evaluator

The Day 5 Session 1 analyzer reads `tests/fixtures/nftables-ruleset.json` and `tests/expected_flows.json`. It evaluates eligible flows offline and does not send traffic. Details are in `docs/analyzer.md`.

I conducted this Day 5 Session 1 testing in the isolated Ubuntu VM. These results were confirmed from actual Aegis Ubuntu VM screenshots reviewed by ChatGPT. They are Day 5 static evaluator and offline unit-test results. They are not Day 4 traffic-validation results. Claude scratch-environment results are not Aegis VM evidence. Raw Day 5 report files remain inside the VM and have not been transferred into the Windows repository.

- Python 3.12.3
- All eight transferred files verified against their SHA-256 manifest before copying, after copying, and after testing
- Analyzer exit code 0
- 28/28 eligible static flows matched their expected verdict and deciding rule
- 2/2 representative TCP reply packets matched
- Three runtime-only records explicitly excluded
- Zero flow violations, weaknesses, or unknowns
- Unit test exit code 0
- All 29 automated unit tests completed successfully in 0.034 seconds

An initial invocation used `-8` instead of `-B`. Python rejected that command before the analyzer executed. This was a command-entry error, not an analyzer failure.

Evidence directory: `~/aegis-day5-session1/`

- `analyzer-report.txt` SHA-256: `5383ae022037a616f3dd4cdc9d957f19f9bd3bfd7c31229437fea8938e983b83`
- `unit-tests.txt` SHA-256: `bc7f61259e2cf225466efaccd979d647ab46a4253cbf41535e91319aa1319999`

The genuine ruleset fixture is unchanged. SHA-256: `259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368`.

## Day 6 structural analyzer

The Day 6 analyzer reuses the genuine fixture and expected flows. It adds bounded structural risk checks and JSON reporting. It does not send traffic. Details are in `docs/analyzer.md`.

I conducted this Day 6 testing in the isolated Ubuntu VM. These results were confirmed from actual Aegis Ubuntu VM screenshots reviewed by ChatGPT on December 24, 2026. They are Day 6 static structural analysis and offline unit-test results. They are not Day 4 traffic-validation results. They are not Day 5 Session 1 results. Claude scratch-environment results, including the randomized 12,000-rule-pair coverage testing, are not Aegis VM evidence. Raw Day 6 report files remain inside the VM and have not been transferred into the Windows repository. This document does not reconstruct those files.

- 11/11 transfer file SHA-256 checks passed on read-only optical media, after copying, and after testing
- 68/68 unit tests passed in 0.175 seconds. I confirmed exit code 0. The saved test output was independently visible in the screenshot
- Analyzer exit code 0
- 28/28 eligible static flows matched their expected verdict and deciding rule
- 2/2 representative TCP reply packets matched
- Three runtime-only records explicitly excluded
- Zero flow, reply, or structural violations, weaknesses, or unknowns
- Zero provisional results and findings
- Eight informational structural findings
- Valid JSON report confirmed using `json.tool`
- No network traffic sent

Evidence directory: `~/aegis-day6/`

- `unit-tests.txt` SHA-256: `bd5270aac4bc45db6867f846f2ef369c4acc9159f4d62c4f0c7b22c957764130`
- `analyzer-report.txt` SHA-256: `646da648bcc0b468e5983953dc6276ca7482f93b67b06887918d6e6d986b8074`
- `analyzer-report.json` SHA-256: `c7bd65bcde84ccef7795dd7b30ff614060b4cf269884ad730a96a5c4e81012fe`

Day 6 mutation tests were offline tests against copied configurations. They were not live network experiments. The analyzer remains bounded to the documented Aegis policy subset. A clean report does not prove universal firewall security.

## Out of scope

- Day 4 interruption verification
- Live-connection anti-spoofing
- Weakened-policy runtime experiments

## Safe test sequence (Ubuntu VM only)

Run these only after the VM network adapters are disconnected and the scripts have been copied into the VM. Do not run them on the Windows host.

1. Confirm the VM has no connected external interface, no non-loopback host address, and no external IPv4 or IPv6 route in any table.
2. `sudo bash lab/setup.sh`
3. `sudo bash tests/baseline.sh`
4. `sudo bash lab/apply-firewall.sh`
5. Review `sudo ip netns exec aeg-fw nft -s list ruleset` and, if approved, write `firewall/aegis.approved.txt` from that VM output.
6. `sudo bash tests/validate-firewall.sh`
7. `sudo bash lab/teardown.sh`
8. Record actual results in `PROJECT_STATUS.md`. Do not treat static checks, Claude scratch-environment results, or manual observations as automated Aegis VM validation evidence.

Day 5 Session 1 and Day 6 analysis are separate from that traffic sequence:

```text
python3 -m analyzer.main
python3 -m analyzer.main --json
python3 -B -m unittest discover -s tests -p 'test_analyzer.py' -v
```
