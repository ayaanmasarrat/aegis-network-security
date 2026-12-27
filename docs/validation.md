# Aegis Day 4 firewall validation

This document describes the Day 4 runtime validation suite. The suite checks that the approved firewall policy enforces the expected traffic restrictions in the isolated Aegis network.

The normal Day 4 validation milestone is complete. The confirmed VM results below are actual Aegis VM evidence from testing I conducted in the isolated Ubuntu environment. Claude scratch-environment results are not Aegis VM evidence. Raw VM evidence remains in the original validation directories and has not been transferred into the Windows repository.

This is runtime firewall validation. Day 5 Session 1 static flow evaluation is implemented and verified. Day 6 structural risk analysis is implemented and verified as offline analysis. Day 6 results are not Day 4 runtime traffic-validation results.

## Purpose

After Day 3 loads `table inet aegis` inside `aeg-fw`, Day 4 sends controlled probes between the named Aegis namespaces and records whether the installed policy allowed or denied each flow.

Temporary Python standard-library listeners and clients are lab probes. They are not real SSH or TLS servers.

## Files

| File | Role |
| --- | --- |
| `tests/validate-firewall.sh` | Bash entry point and safety wrapper |
| `tests/firewall_validation.py` | Python validation engine |
| `tests/expected_flows.json` | Declarative expected traffic flows |
| `firewall/aegis.approved.txt` | Human-reviewed stateless snapshot of `nft -s list ruleset` from `aeg-fw` |

`firewall/aegis.approved.txt` was established from the human-reviewed installed VM ruleset. The suite never generates or updates that file. The Windows reconstruction matched the original VM checksum and byte count.

## Safety model

The wrapper reuses the Day 2 and Day 3 safeguards:

- Linux and root checks
- VM isolation checks
- root-controlled `/run/aegis/lab.state` ownership record
- namespace identity verification
- shared topology verification from `lab/common.sh`
- forwarding disabled before testing
- no unexpected namespace processes before testing

The complete stateless ruleset inside `aeg-fw` must match `firewall/aegis.approved.txt` before forwarding is enabled. The comparison uses exact bytes from `nft -s list ruleset`, including LF endings and trailing newlines, and covers the entire ruleset, not only `table inet aegis`. Unexpected tables, extra rules, dormant tables, and policy changes cause a refusal.

The same comparison is repeated after testing. No normal validation command may bypass this check or rewrite the approved snapshot.

Direct invocation of `tests/firewall_validation.py --mode suite` still runs the same isolation, ownership, identity, topology, idle-process, and approved-snapshot preflight. Suite mode accepts only the canonical flow and snapshot paths.

The firewall namespace identity is checked immediately before forwarding or connection-tracking changes.

The VM root-namespace ruleset is compared before and after the run with exact `nft -s list ruleset` bytes, including when the initial root ruleset is empty and when the engine exits unsuccessfully. The suite must not change Windows networking, the VM root firewall, host routes, or external network settings.

The Python engine stays in the VM root namespace. Listeners, probes, and captures run as child processes through `ip netns exec`.

## Approved snapshot preparation

Create the snapshot only inside the isolated Ubuntu VM, after setup, baseline, and firewall installation, and only after reviewing the installed policy.

```text
sudo bash lab/setup.sh
sudo bash tests/baseline.sh
sudo bash lab/apply-firewall.sh
sudo ip netns exec aeg-fw nft -s list ruleset
```

Review that output. If it is the approved policy, write the snapshot with Unix LF line endings:

```text
sudo ip netns exec aeg-fw nft -s list ruleset > firewall/aegis.approved.txt
```

Do not create this file on the Windows host from memory or from `firewall/aegis.nft`. The snapshot must come from the installed VM ruleset. Transfer the reviewed file into the VM working copy before running validation if the snapshot was stored outside the VM.

## Usage

Run these commands only inside the isolated Ubuntu VM, from the repository root, after external VM networking is disconnected and administratively disabled.

```text
sudo bash lab/setup.sh
sudo bash tests/baseline.sh
sudo bash lab/apply-firewall.sh
sudo bash tests/validate-firewall.sh
sudo bash lab/teardown.sh
```

`tests/baseline.sh` must run before the firewall is loaded. After the policy is loaded, baseline refuses to run.

Validation refuses to start if:

- the approved snapshot is missing, empty, or different from the installed ruleset
- forwarding is already enabled
- unexpected namespace processes are present
- topology, identity, or isolation checks fail

Evidence is written to a securely created unique directory:

```text
/var/tmp/aegis-day4-validation-XXXXXXXX/
```

That directory is separate from Day 3 evidence. A new run creates a new directory and does not overwrite earlier Day 4 or Day 3 artifacts.

## Test methodology

Each traffic test records the expected result, the actual result, listener or capture readiness where applicable, and the relevant named counter values before and after the probe, plus the delta.

Destination TCP and UDP services are checked locally inside their own namespaces. A readiness file alone is not treated as proof that the service is reachable.

TCP probes distinguish connection-establishment timeout from a later application-response timeout. For a negative TCP test, successful connection establishment is a policy failure even if the application response later fails.

Ping execution errors are classified as `ERROR`, not as successful blocking.

If a required positive control or prerequisite check fails, later dependent tests are not treated as successful validation.

Counters are read from nftables JSON and identified by both chain name and unique rule comment. Missing, malformed, or duplicate required counters are infrastructure errors.

Exact packet counts are not required. The suite requires a positive delta on the expected counter.

Classification:

- `PASS`: expected behavior occurred with supporting evidence
- `FAIL`: observed policy behavior contradicts the expectation
- `ERROR`: infrastructure, execution, or evidence collection failure
- `SKIP`: explicitly unsupported optional test, with a documented reason

A missing response alone is not treated as a firewall drop. A connection refusal is not a successful negative test for this silent-drop policy.

Every TCP or UDP deny test starts a verified destination listener where a destination service is applicable.

IPv4 inter-zone tests confirm that forwarding remains enabled in `aeg-fw`.

IPv6 packet filtering is attempted only when link-local addresses are present. Neighbor discovery may be blocked before an echo request is transmitted, so a missing IPv6 reply is not by itself proof that the INPUT echo-request path was exercised. The suite therefore requires a positive `input-deny-ipv6` counter delta as runtime filtering evidence. IPv6 forwarding is inspected as configuration and is not enabled merely to exercise a rule.

Established return traffic is checked through the successful employee-to-server TCP/443 application exchange and a positive delta on `fwd-allow-established`.

## Implemented test matrix

| Test | Expected result | Counter evidence |
| --- | --- | --- |
| Full installed policy matches approved snapshot | Identical | snapshot comparison |
| Employee to server TCP/443 | Allowed with verified application response | `forward` / `fwd-allow-443` and `fwd-allow-established` |
| Employee to server TCP/22 | Denied | `forward` / `fwd-deny-22` |
| Employee to server TCP/8080 | Denied | `forward` / `fwd-default-drop` |
| Employee to server UDP/443 | Denied | `forward` / `fwd-default-drop` |
| Employee to guest TCP/443 | Denied | `forward` / `fwd-default-drop` |
| Guest to server TCP/443 | Denied | `forward` / `fwd-deny-guest` |
| Guest to employee TCP/443 | Denied | `forward` / `fwd-deny-guest` |
| Server initiates connection to employee TCP/443 | Denied | `forward` / `fwd-deny-server` |
| Server initiates connection to guest TCP/443 | Denied | `forward` / `fwd-deny-server` |
| Server-originated traffic from source port 443 | Denied | `forward` / `fwd-deny-server` |
| Each endpoint pings its own gateway | Allowed | `input` / `input-allow-icmp-emp`, `input-allow-icmp-srv`, `input-allow-icmp-gst` |
| Each endpoint pings either other gateway | Denied | `input` / `input-default-drop` |
| Employee-to-server ICMP | Denied | `forward` / `fwd-default-drop` |
| Guest-to-server ICMP | Denied | `forward` / `fwd-deny-guest` |
| Each endpoint initiates unsolicited firewall-local TCP | Denied | `input` / `input-default-drop` |
| IPv4 source/interface mismatch | Denied | `anti_spoof` / `spoof-deny-emp` |
| Unused source address within the same subnet | Denied | `anti_spoof` / `spoof-deny-emp` |
| IPv6 traffic to the firewall, where feasible | Denied | `input` / `input-deny-ipv6` |
| IPv6 forwarding state | Disabled | configuration inspection |
| Final repeat of employee-to-server TCP/443 | Allowed | `forward` / `fwd-allow-443` |
| Repeat snapshot comparison after testing | Identical | snapshot comparison |

The anti-spoofing probes send bounded raw ICMP packets from `aeg-emp` with source `10.10.99.10` or `10.10.10.99`. They do not change endpoint interface addresses.

A spoof test is `PASS` only when the spoofed packet is observed on `fw-emp`, `spoof-deny-emp` increases, and the packet is not observed on `fw-srv`. If the packet never reaches `fw-emp`, the result is `ERROR`. If the packet reaches the firewall but `spoof-deny-emp` does not increase, the result is `FAIL`, even if a later drop counter increases.

## Packet evidence

Selected captures are taken inside `aeg-fw` on internal interfaces only:

- successful employee-to-server TCP/443 on `fw-emp` and `fw-srv`
- denied employee-to-server TCP/22 on `fw-emp` and `fw-srv`
- anti-spoofing probes on `fw-emp` and `fw-srv`

Captures use flow-specific filters. The engine waits until `tcpdump` reports that it is listening, then records readiness, process exit status, read status, matching ingress and egress observations, and kernel capture-drop statistics. Missing or invalid capture evidence is not treated as successful capture validation. Captures can still miss packets if startup is late. Capture files are supporting evidence, not a replacement for counter checks.

A read-only nftables JSON export is stored as `nftables-ruleset.json`. Day 5 Session 1 uses a genuine VM-derived copy of that export as the offline analyzer fixture. Day 6 structural analysis reuses that fixture. Day 6 Ubuntu verification is complete and is recorded in `docs/analyzer.md`. Day 6 mutation tests were offline tests against copied configurations. They were not live network experiments.

## Results and evidence contents

Each run writes:

- `summary.txt` readable terminal summary
- `results.json` structured results
- approved policy checksum
- kernel and nftables versions
- run timestamp
- expected and observed outcomes
- counter values before and after each probe, plus deltas
- before-and-after stateless firewall rulesets
- selected packet captures and capture statistics
- cleanup status

Do not invent results. Record only output from an actual VM run.

## Confirmed Aegis VM results

I conducted these validation runs in the isolated Aegis Ubuntu VM. They are actual Aegis VM evidence. Claude scratch-environment results are not Aegis VM evidence. Raw VM evidence remains in the original validation directories and has not been transferred into the Windows repository.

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

## Cleanup

Cleanup order:

1. Disable IPv4 forwarding in the identity-verified firewall namespace.
2. Stop and reap only processes started by the test runner, after verifying PID and start-time identity.
3. Verify that no test processes remain in the Aegis namespaces.
4. Verify that forwarding is disabled.
5. Record cleanup results.

The Bash wrapper stays alive while Python runs so its `EXIT`, `SIGINT`, `SIGTERM`, and `SIGHUP` traps remain available. A failed cleanup makes the complete validation run unsuccessful.

The suite does not use indiscriminate process termination.

## Recovery after SIGKILL or an interrupted run

`SIGKILL` cannot be trapped. If a run is killed or interrupted:

1. Confirm the VM is still isolated.
2. Inspect processes: `sudo ip netns pids aeg-fw`, and the same for `aeg-emp`, `aeg-srv`, and `aeg-gst`.
3. Stop only leftover validation processes that you can identify. Do not kill unrelated processes.
4. Confirm IPv4 forwarding in `aeg-fw`: `sudo ip netns exec aeg-fw sysctl -n net.ipv4.ip_forward` should be `0`.
5. If forwarding is still enabled and `aeg-fw` still matches `/run/aegis/lab.state`, disable it with `sudo ip netns exec aeg-fw sysctl -w net.ipv4.ip_forward=0`.
6. If the lab state is uncertain, use verified teardown and setup rather than guessing.

## Limitations

- Temporary Python services are not real SSH or TLS servers.
- The first VM validation run recorded one ERROR because the employee-to-server UDP/443 probe subprocess exceeded its deadline. The exact cause was not confirmed.
- A Ctrl+C interruption test was attempted, but its execution and separate evidence were not confirmed.
- OUTPUT policy accept remains an intentional Day 3 MVP limitation.
- Live-connection anti-spoofing was not implemented. A reliable test would need an established allowed session and a later spoofed injection on that live flow, which substantially increases complexity. The implemented anti-spoofing tests cover unused and mismatched source addresses on new probes.
- IPv6 packet tests distinguish inspection failure from missing link-local addresses. Neighbor discovery may be blocked before an echo request is transmitted. Runtime IPv6 filtering evidence therefore depends on a positive `input-deny-ipv6` counter delta, not on a missing reply alone. IPv6 forwarding is reported as configuration inspection and is not enabled to generate forwarded IPv6 packets.
- Connection tracking is cleared once before traffic testing, while forwarding is still disabled.
- An overall `PASS` requires every essential test to pass, successful cleanup, a successful final policy comparison, and a successful VM root firewall comparison. Only the optional IPv6 packet test may be skipped, and only when inspection succeeds and IPv6 link-local addresses are absent.
- Live-connection anti-spoofing and weakened-policy experiments remain pending.
- Day 5 Session 1 static flow evaluation is implemented and verified. Day 6 structural risk analysis is implemented and verified as offline analysis. A clean Day 6 report does not prove universal firewall security.

## Day 5 compatibility

`tests/expected_flows.json` records source, destination, interfaces where relevant, protocol, port, expected result, and expected counter information. The analyzer reuses those records for static flow evaluation and topology. Structural authorization patterns are explicitly defined for the bounded Aegis policy. They are not dynamically derived from the flow file. See `docs/analyzer.md`.

## Day 6 Ubuntu results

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

Day 6 mutation tests were offline tests against copied configurations. They were not live network experiments.

## Status distinction

- Day 3 automation lifecycle and safety checks remain distinct from Day 4 results.
- Claude scratch-environment results remain distinct from actual Aegis VM evidence.
- The normal Day 4 validation milestone is complete.
- Interruption verification and weakened-policy testing are carried forward.
- Day 5 Session 1 static flow evaluation is implemented and verified.
- Day 6 structural risk analysis is implemented and verified as offline analysis.
- The Day 4 results in this document remain historical runtime traffic-validation evidence.
