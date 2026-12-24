# Aegis Day 5 static flow evaluator

This document describes the current Day 5 Session 1 analyzer. It is a preliminary record of the offline flow evaluator. Structural risk checks and final reporting remain pending.

This is static analysis. It does not send traffic. It is not the Day 4 runtime validation suite.

## Purpose

The analyzer reads an nftables JSON export and `tests/expected_flows.json`. It builds one first packet for each eligible flow, walks the documented Aegis subset of nftables, and compares the observed verdict and deciding rule with the expected flow record.

An allow result means the exported policy permits that packet. It does not prove that routing, forwarding, or the destination service works.

## Current scope

Session 1 implements:

- JSON parsing for the bounded Aegis ruleset
- a shared matching model
- flow evaluation, including the deciding rule
- representative TCP reply packets for flows that record `established_counter`
- a terminal report labeled as Session 1 flow evaluation only

Pending, and not claimed by this document:

- Day 6 structural risk checks, including anti-spoofing coverage, unneeded accepts, chain policy, IPv6-drop position, and one-rule shadowing
- final JSON reporting
- weakened-policy runtime experiments in the Aegis VM

Anything not listed as allowed in `tests/expected_flows.json` is unapproved. Session 1 does not yet report unneeded or overly broad accept rules.

## Files

| File | Role |
| --- | --- |
| `analyzer/parser.py` | Reads nftables JSON and expected-flow input |
| `analyzer/model.py` | Shared rule model and three-valued matching |
| `analyzer/evaluator.py` | Builds packets and walks chains |
| `analyzer/main.py` | Command-line runner and Session 1 terminal report |
| `tests/expected_flows.json` | Authoritative expected verdicts and deciding rules |
| `tests/fixtures/nftables-ruleset.json` | Genuine VM-derived nftables JSON fixture |
| `tests/test_analyzer.py` | Offline unit tests |

The analyzer uses only the Python standard library. Run it with `python3 -m analyzer.main`.

## Inputs

Default inputs, from the repository root:

- `tests/fixtures/nftables-ruleset.json`
- `tests/expected_flows.json`

The fixture is the genuine VM export. Size: 7,693 bytes. SHA-256: `259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368`.

Keep a JSON export together with that run's Day 4 `results.json`. The Day 4 engine writes `nftables-ruleset.json` before it stops on a snapshot mismatch, so the export alone does not prove that the installed policy was approved.

## Usage

Run these commands only as offline analysis. They do not load nftables, create namespaces, or send packets.

```text
python3 -m analyzer.main
python3 -B -m unittest discover -s tests -p 'test_analyzer.py' -v
```

Optional paths:

```text
python3 -m analyzer.main --ruleset tests/fixtures/nftables-ruleset.json --flows tests/expected_flows.json
```

## Supported semantics

The evaluator supports the forms in the genuine export, plus address prefixes, inline sets, port ranges, `udp dport`, and `tcp sport`.

- `iifname` and `oifname` are exact names. A wildcard is unsupported.
- `ip saddr` and `ip daddr` also require IPv4. `ip saddr != X` does not match IPv6.
- IPv6 ICMP is distinct from IPv4 ICMP. An IPv4 ICMP payload match does not match an IPv6 packet.
- `ct state` may be one value, a list, or an inline set. Order carries no meaning.
- The approved TCP/443 rule requires a new connection and an initial SYN.
- `counter` does not affect the verdict.
- The first accept or drop wins. The chain policy applies if nothing matches.
- PREROUTING runs first. An accept there only passes the packet on. A drop is final. INPUT is used when the destination zone is the firewall; otherwise FORWARD is used.
- The outgoing interface is treated as unknown during PREROUTING.
- A `ct state` condition in a chain at priority `-200` or lower is UNKNOWN.
- Comments name a rule. They do not decide what the rule does.

TCP flows are evaluated as new connections with SYN only. UDP, ping, and spoof flows are new. Ping and spoof use ICMP echo-request. Spoof records use `spoof_address`. Source port is unknown unless `source_port` is present. Flows with `established_counter` also evaluate one reply packet with swapped interfaces, addresses, and ports, SYN and ACK set, and state established.

`policy-snapshot-match`, `policy-snapshot-match-final`, and `ipv6-forwarding-disabled` are runtime-only records. They are reported as `NOT ANALYZED`. They do not make an otherwise supported analysis incomplete.

## Report classes and exit codes

The Session 1 report is headed `Static analysis, no traffic sent` and states that structural risk analysis is not included. It prints the SHA-256 of both input files.

| Class | Meaning |
| --- | --- |
| FLOW | Eligible flow or reply result, with expected and observed verdict and rule |
| VIOLATION | An expected flow received the opposite verdict |
| WEAKNESS | The verdict matched, but the deciding rule did not |
| UNKNOWN | The rule or flow could not be evaluated |
| NOT ANALYZED | Outside static analysis |
| INCOMPLETE | Unsupported or unresolved semantics remain |

The report does not print PASS or FAIL. Those words belong to the Day 4 runtime suite.

Exit codes:

- `0`: clean Session 1 flow evaluation
- `1`: flow-level violation or weakness
- `2`: incomplete or unknown
- `3`: input error

If a confirmed violation and an unknown finding both exist, the exit code is `2`.

## Confirmed Ubuntu results

These results were confirmed from actual Aegis Ubuntu VM screenshots reviewed by ChatGPT. They are Day 5 static evaluator and offline unit-test results. They are not Day 4 traffic-validation results. Claude scratch-environment results are not Aegis VM evidence.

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

Raw Day 5 report files remain inside the VM and have not been transferred to Windows. This document does not reconstruct those files.

The genuine ruleset fixture is unchanged.

## Limitations

- Session 1 evaluates flows. It does not complete structural risk analysis.
- The analyzer covers a documented subset of nftables. It is not a general nftables analyzer.
- Unsupported objects, table flags, jumps, and unresolved semantics make the report INCOMPLETE.
- A rule hidden by several earlier rules together is not reported.
- A rule made unreachable by a different chain is not reported.
- Later spoofed packets inside a live connection are outside this static check.
- Weakened-policy runtime experiments remain pending.
- The Day 4 first-run employee-to-server UDP/443 ERROR remains unexplained by this analyzer.
- Day 6 structural checks and final reporting remain pending.
