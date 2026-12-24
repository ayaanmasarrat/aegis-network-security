# Aegis

Aegis is an isolated network-lab project for learning and demonstrating segmented routing and a first firewall policy. Three endpoint zones connect only through a firewall namespace. The Day 2 networking baseline is complete. Day 3 adds an nftables policy file and installer. User-reported Day 3 automation lifecycle and safety checks succeeded in the isolated Ubuntu VM. The normal Day 4 firewall validation milestone is complete. Day 5 Session 1 static flow evaluation and offline unit testing succeeded in the isolated Ubuntu VM. Day 6 structural risk analysis, reporting, and offline unit testing succeeded in the isolated Ubuntu VM. Interruption verification, live-connection anti-spoofing, and weakened-policy runtime experiments remain pending.

## Purpose

Aegis models a small internal network with employee, server, and guest zones. The lab shows namespace isolation, addressing, routing, and forwarding, then a limited firewall policy. Disabled IP forwarding prevents inter-endpoint routing. That idle routing state is not a firewall security policy.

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

Current lab:

- Ubuntu 24.04 LTS in an isolated VirtualBox VM
- Linux network namespaces and veth pairs
- Bash, `iproute2`, `sysctl`, ping, and nftables
- Manual packet inspection with tools such as TCPDump

Day 4 validation-suite files:

- `tests/validate-firewall.sh`
- `tests/firewall_validation.py`
- `tests/expected_flows.json`
- `docs/validation.md`
- `firewall/aegis.approved.txt`

Analyzer files:

- `analyzer/parser.py`
- `analyzer/model.py`
- `analyzer/evaluator.py`
- `analyzer/checks.py`
- `analyzer/main.py`
- `tests/fixtures/nftables-ruleset.json`
- `tests/test_analyzer.py`
- `docs/analyzer.md`

The analyzer is an offline flow evaluator and bounded structural risk analyzer for a documented subset of nftables. It is not a general nftables analyzer. A clean report does not prove universal firewall security.

The installer may use the Python standard library only to parse nftables JSON. The Day 4 engine and the Day 5 analyzer also use only the Python standard library.

## Firewall policy

`firewall/aegis.nft` defines `table inet aegis` for `aeg-fw` only:

- The `anti_spoof` PREROUTING chain drops IPv4 source-address mismatches.
- INPUT drops IPv6 and invalid packets, then allows loopback, established/related traffic, and endpoint-to-own-gateway ICMP echo requests.
- FORWARD allows established/related traffic and employee-to-server TCP/443 with the tested SYN flags expression. TCP/22, guest traffic, server-initiated traffic, and remaining forwards are dropped.
- OUTPUT policy accept is an intentional MVP limitation.

`lab/apply-firewall.sh` syntax-checks and loads that file inside `aeg-fw`, then verifies the installed base chains from nftables JSON. `tests/baseline.sh` refuses to run if a firewall policy is already loaded. Claude review-container results are not Aegis VM test evidence.

## Current verified results

These statements use only previously recorded manual observations and user-reported results. Manual traffic validation is distinct from automation lifecycle and safety-check results.

### Day 2 results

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

### Day 3 user-reported manual results

These Day 3 results are manual traffic-validation results. They are distinct from the later automation lifecycle and safety-check results.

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

Guest-to-employee success with forwarding enabled remains a routing sanity check, not an approved security policy.

### Day 3 user-reported automation lifecycle and safety-check results

These results were reported by the user from the isolated Ubuntu 24.04.5 LTS VM. They are distinct from the earlier Day 3 manual traffic validation. They are not comprehensive automated traffic-validation results.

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

### Day 4 user-reported normal validation results

These results were reported by the user from the isolated Aegis Ubuntu VM. They are actual Aegis VM evidence. Claude scratch-environment results are not Aegis VM evidence. Raw VM evidence remains in the original validation directories and has not been transferred into the Windows repository.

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

The normal Day 4 validation milestone is complete. Those Day 4 results are runtime traffic-validation evidence. They are distinct from the later Day 5 static evaluator results.

### Day 5 Session 1 Ubuntu results

These results were confirmed from actual Aegis Ubuntu VM screenshots reviewed by ChatGPT. They are Day 5 static evaluator and offline unit-test results performed inside Ubuntu. They are not Day 4 traffic-validation results. Claude scratch-environment results are not Aegis VM evidence. Raw Day 5 report files remain inside the VM and have not been transferred to Windows.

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

Day 5 Session 1 is complete. Day 6 structural analysis is recorded below. Weakened-policy runtime experiments remain pending. See `docs/analyzer.md`.

### Day 6 Ubuntu results

These results were confirmed from actual Aegis Ubuntu VM screenshots reviewed by ChatGPT on December 24, 2026. They are Day 6 static structural analysis and offline unit-test results performed inside Ubuntu. They are not Day 4 traffic-validation results. They are not Day 5 Session 1 results. Claude scratch-environment results, including the randomized 12,000-rule-pair coverage testing, are not Aegis VM evidence. Raw Day 6 report files remain inside the VM and have not been transferred to Windows. This document does not reconstruct those files.

- 11/11 transfer file SHA-256 checks passed on read-only optical media, after copying, and after testing
- 68/68 unit tests passed in 0.175 seconds. The user confirmed exit code 0. The saved test output was independently visible in the screenshot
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

The genuine ruleset fixture is unchanged. SHA-256: `259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368`.

Day 6 mutation tests were offline tests against copied configurations. They were not live network experiments. The analyzer remains bounded to the documented Aegis policy subset. A clean report does not prove universal firewall security.

Day 6 Ubuntu verification is complete. Weakened-policy runtime experiments, live-connection anti-spoofing, and interruption verification remain pending.

## Isolated VM requirements

Run lab scripts only inside the isolated Ubuntu VM. Do not run them on the Windows host.

- Disconnect and administratively disable external VM networking during testing.
- Confirm there is no connected external interface, no non-loopback host address, and no external IPv4 or IPv6 route.
- Do not change host-network or global firewall settings.
- Use this sequence from the repository root:

```text
sudo bash lab/setup.sh
sudo bash tests/baseline.sh
sudo bash lab/apply-firewall.sh
sudo bash tests/validate-firewall.sh
sudo bash lab/teardown.sh
```

Run `tests/baseline.sh` before loading the firewall policy. After the policy is loaded, baseline refuses to run.

Day 4 validation requires the human-reviewed `firewall/aegis.approved.txt` established from the installed VM ruleset. See `docs/validation.md`.

Day 5 Session 1 and Day 6 analysis do not send traffic and do not replace the Day 4 validation sequence.

```text
python3 -m analyzer.main
python3 -m analyzer.main --json
python3 -B -m unittest discover -s tests -p 'test_analyzer.py' -v
```

## Future milestones

- Day 4 interruption verification
- Live-connection anti-spoofing and weakened-policy runtime experiments
- Additional documentation required by the project plan, including security requirements and a learning log

See `PROJECT_STATUS.md` for current status and `docs/ai-contributions.md` for AI assistance notes.
