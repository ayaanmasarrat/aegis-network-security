# Aegis offline firewall analyzer

This document describes the current offline analyzer. Day 5 Session 1 flow evaluation was verified in the isolated Ubuntu VM. Day 6 bounded structural risk checks and JSON reporting were later verified in the isolated Ubuntu VM.

This is static analysis. It does not send traffic. It is not the Day 4 runtime validation suite.

## Purpose

The analyzer reads an nftables JSON export and `tests/expected_flows.json`. It builds one first packet for each eligible flow, walks the documented Aegis subset of nftables, and compares the observed verdict and deciding rule with the expected flow record. It then runs bounded structural checks for default-deny policy, anti-spoofing, least privilege, IPv6 rule order, connection-state and loopback exceptions, employee-to-server TCP/443 constraints, and single-rule shadowing.

An allow result means the exported policy permits that packet. It does not prove that routing, forwarding, or the destination service works.

```mermaid
flowchart TD
    json["nftables JSON export"]
    flows["tests/expected_flows.json"]
    main["analyzer/main.py<br/>orchestrates parsing, evaluation,<br/>structural checks, and reporting"]
    parser["analyzer/parser.py"]
    evaluator["analyzer/evaluator.py<br/>consumes parsed ruleset and flows"]
    checks["analyzer/checks.py<br/>consumes parsed ruleset and flows"]
    model["analyzer/model.py<br/>shared modeling and matching library"]
    terminal["terminal report"]
    jsonreport["JSON report"]

    json --> main
    flows --> main
    main --> parser
    parser --> evaluator
    parser --> checks
    evaluator --> main
    checks --> main
    main --> terminal
    main --> jsonreport
    model -.-> parser
    model -.-> evaluator
    model -.-> checks
```

`analyzer/main.py` orchestrates the run. `analyzer/model.py` is a shared library used by the parser, evaluator, and structural checks. It is not a separate sequential processing stage. The evaluator and structural checks consume the parsed ruleset and expected-flow data.

## Current scope

The analyzer implements:

- JSON parsing for the bounded Aegis ruleset
- a shared matching model, including bounded `covers()`
- flow evaluation, including the deciding rule
- representative TCP reply packets for flows that record `established_counter`
- structural risk checks
- a terminal report and optional JSON report

Pending, and not claimed by this document:

- weakened-policy runtime experiments in the Aegis VM
- live-connection anti-spoofing
- Day 4 interruption verification

The analyzer remains bounded to the documented Aegis policy subset. A clean report does not prove universal firewall security.

Anything not listed as allowed in `tests/expected_flows.json` is unapproved. Loopback and established/related accepts are authorized exceptions when they remain constrained.

## Files

| File | Role |
| --- | --- |
| `analyzer/parser.py` | Reads nftables JSON and expected-flow input |
| `analyzer/model.py` | Shared rule model, three-valued matching, and `covers()` |
| `analyzer/evaluator.py` | Builds packets and walks chains |
| `analyzer/checks.py` | Bounded structural risk checks |
| `analyzer/main.py` | Command-line runner, terminal report, and JSON report |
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
python3 -m analyzer.main --json
python3 -B -m unittest discover -s tests -p 'test_analyzer.py' -v
```

Optional paths:

```text
python3 -m analyzer.main --ruleset tests/fixtures/nftables-ruleset.json --flows tests/expected_flows.json
python3 -m analyzer.main --json-out analyzer-report.json
```

## Supported semantics

The evaluator supports the forms in the genuine export, plus address prefixes, inline sets, port ranges, `udp dport`, and `tcp sport`.

- `iifname` and `oifname` are exact names. A wildcard is unsupported.
- `ip saddr` and `ip daddr` also require IPv4. `ip saddr != X` does not match IPv6.
- IPv6 ICMP is distinct from IPv4 ICMP. An IPv4 ICMP payload match does not match an IPv6 packet.
- `ct state` may be one value or an inline set. A plain list is supported only with `in`. Plain-list `==` and `!=` forms are unsupported. Order carries no meaning. This list distinction is a conservative analyzer rule; it is not a live nftables verification result.
- Negated interface matches are unsupported for coverage when the interface universe cannot be represented.
- Port sets are supported only as finite integers, ranges, or inline sets of those forms. Named sets remain unsupported.
- The approved TCP/443 rule requires a new connection and an initial SYN.
- `counter` does not affect the verdict.
- The first accept or drop wins. The chain policy applies if nothing matches.
- PREROUTING runs first. An accept there only passes the packet on. A drop is final. INPUT is used when the destination zone is the firewall; otherwise FORWARD is used.
- The outgoing interface is treated as unknown during PREROUTING.
- A `ct state` condition in a chain at priority `-200` or lower is UNKNOWN.
- Comments name a rule. They do not decide what the rule does.

TCP flows are evaluated as new connections with SYN only. UDP, ping, and spoof flows are new. Ping and spoof use ICMP echo-request. Spoof records use `spoof_address`. Source port is unknown unless `source_port` is present. Flows with `established_counter` also evaluate one reply packet with swapped interfaces, addresses, and ports, SYN and ACK set, and state established.

`policy-snapshot-match`, `policy-snapshot-match-final`, and `ipv6-forwarding-disabled` are runtime-only records. They are reported as `NOT ANALYZED`. They do not make an otherwise supported analysis incomplete.

## Structural checks

The structural engine uses rule semantics, not comments.

- INPUT and FORWARD must use default-drop policy, even when a final explicit drop exists.
- PREROUTING default accept is intentional.
- An empty OUTPUT chain with default accept is an explicitly documented MVP limitation and is reported as INFO. Any other OUTPUT configuration is UNKNOWN and incomplete.
- Authorized accept patterns are Aegis-specific MVP requirements. They are not dynamically derived from arbitrary flow files.
- Each zone must drop IPv4 packets whose source is not that zone's exact host address, on that zone's firewall interface, before later processing.
- Anti-spoofing must run before connection tracking.
- A demonstrated PREROUTING anti-spoofing bypass is a WEAKNESS. A PREROUTING accept whose safety cannot be proven is UNKNOWN and makes the analysis incomplete. A PREROUTING accept is treated as safe only when spoofed packets are impossible or already dropped.
- INPUT and FORWARD must drop IPv6 before any accept that can match IPv6.
- Accept rules must stay within authorized traffic: constrained loopback, established/related only, own-gateway ICMP, or employee-to-server TCP/443 with the required interfaces, addresses, port, new state, and initiating SYN.
- `covers()` reports TRUE, FALSE, or UNKNOWN for single-rule packet-space coverage. Shadowing is claimed only when coverage is proven.

Intentional explicit drop rules retained for counter visibility are reported as INFO. They are not weaknesses.

## Report classes and exit codes

The report is headed `Static analysis, no traffic sent`. JSON output includes `analysis_type` with that same meaning. The report prints the SHA-256 of both input files, flow results, reply results, structural findings, and separate flow, reply, and structural totals. Provisional counts are labeled when analysis is incomplete.

| Class | Meaning |
| --- | --- |
| FLOW | Eligible flow or reply result, with expected and observed verdict and rule |
| VIOLATION | An expected flow received the opposite verdict |
| WEAKNESS | A required protection is missing or too broad, or the deciding rule did not match |
| INFO | True, with no security effect that changes the exit code |
| UNKNOWN | The rule or flow could not be evaluated |
| NOT ANALYZED | Outside static analysis |
| INCOMPLETE | Unsupported or unresolved semantics remain |

The report does not print PASS or FAIL. Those words belong to the Day 4 runtime suite.

Exit codes:

- `0`: clean supported analysis
- `1`: confirmed violation or weakness
- `2`: incomplete analysis or unknown results
- `3`: input error

If a confirmed violation and an unknown finding both exist, the exit code is `2`. Informational findings alone do not cause a nonzero exit code. Provisional results are labeled when unsupported semantics remain.

## Confirmed Ubuntu results

I conducted this Day 5 Session 1 testing in the isolated Ubuntu VM. These results were confirmed from actual Aegis Ubuntu VM screenshots reviewed by ChatGPT. They are Day 5 static evaluator and offline unit-test results. They are not Day 4 traffic-validation results. They are not Day 6 structural-analyzer results. Claude scratch-environment results are not Aegis VM evidence.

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

### Day 6 Ubuntu results

I conducted this Day 6 testing in the isolated Ubuntu VM. These results were confirmed from actual Aegis Ubuntu VM screenshots reviewed by ChatGPT on December 24, 2026. They are Day 6 static structural analysis and offline unit-test results. They are not Day 4 traffic-validation results. They are not Day 5 Session 1 results. Claude scratch-environment results, including the randomized 12,000-rule-pair coverage testing, are not Aegis VM evidence. Raw Day 6 report files remain inside the VM and have not been transferred to Windows. This document does not reconstruct those files.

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

The genuine ruleset fixture is unchanged.

Day 6 mutation tests were offline tests against copied configurations. They were not live network experiments.

### Claude Day 6 independent scratch-environment verification

Claude's independent scratch-environment verification is distinct from the actual Aegis VM results above.

- Claude reported that all 63 unit tests of the pre-final-correction revision passed in an independent scratch environment. That result is independent scratch-environment evidence. It is not Aegis VM evidence, and it does not cover the later PREROUTING-safety and exclusive-output corrections.
- Claude's final independent verification of the corrected revision reported 68/68 tests passed on Python 3.12.3, with zero skipped and exit code 0. That result is independent scratch-environment evidence. It is not actual Aegis VM evidence.
- Claude's independent scratch-environment verification included randomized 12,000-rule-pair coverage testing. That testing is not Aegis VM evidence.

## Limitations

- The analyzer covers a documented subset of nftables. It is not a general nftables analyzer. A clean report does not prove universal firewall security.
- Unsupported objects, table flags, jumps, and unresolved semantics make the report INCOMPLETE.
- `covers()` is bounded. It does not emulate nftables, compute multi-rule union coverage, or perform general symbolic analysis.
- TCP flag coverage enumerates the actual supported flag-bit combinations, including ACK `0x10`.
- ICMP negation uses a conservative `other` type so unmodeled ICMP types are not treated as impossible.
- `--json-out` refuses to overwrite input files, protected Aegis policy files, an existing destination, or a symbolic link. Output files are created exclusively.
- A rule hidden by several earlier rules together is not reported.
- A rule made unreachable by a different chain is not reported.
- Later spoofed packets inside a live connection are outside this static check.
- The analyzer parses `ct state invalid`, but it does not require the presence of `input-deny-invalid` or `fwd-deny-invalid` through a dedicated structural check. Claude independently confirmed, in a scratch-environment review, that removing either rule separately from a copied configuration still produces a clean analyzer report with exit code 0. That observation is Claude scratch-environment evidence. Dedicated runtime invalid-state probes remain unimplemented.
- Day 6 mutation tests were offline tests against copied configurations. They were not live network experiments.
- Weakened-policy runtime experiments remain pending.
- Live-connection anti-spoofing remains pending.
- Day 4 interruption verification remains pending.
- The Day 4 first-run employee-to-server UDP/443 ERROR remains unexplained by this analyzer.
