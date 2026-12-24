# Project status

Last updated: 2026-12-24 (America/Chicago)

## Completed work

### Day 7 documentation and portfolio preparation

Day 7 reorganized presentation documents. Implementation files, tests, firewall policies, the approved snapshot, and the genuine fixture were not modified. No networking commands were executed. No Git writes were performed. No new runtime or analyzer results were produced.

- Reorganized `README.md` from a chronological development journal into a project overview with purpose, architecture diagrams, capabilities, policy summary, verified-result table, analyzer quick start, isolated VM runtime instructions, documentation links, and limitations.
- Added GitHub-renderable Mermaid diagrams for the namespace topology and the offline analyzer workflow in `README.md`, `docs/architecture.md`, and `docs/analyzer.md`.
- Created `docs/security-requirements.md` mapping actual Aegis requirements to firewall controls, Day 4 runtime validation, and Day 5/Day 6 static or structural checks. Verified requirements are distinguished from limitations and untested runtime scenarios.
- Created `docs/demo.md` as a two-to-three-minute demonstration runbook with preparation, offline commands, expected documented outcomes, an approved-policy analyzer demonstration, a focused offline mutation-test demonstration, historical runtime evidence, and a fallback path.
- Historical Day 2 through Day 6 evidence remains in `PROJECT_STATUS.md`, `docs/architecture.md`, `docs/validation.md`, `docs/analyzer.md`, and `docs/ai-contributions.md`.
- After ChatGPT and Claude reviews provisionally accepted the Day 7 documentation, authorized documentation-only corrections were applied. Those corrections cover the analyzer invalid-state limitation, 31-scenario evidence classification, topology and analyzer diagrams, demo reproducibility, requirement mapping, recruiter README wording, and review attribution.

The genuine fixture SHA-256 remains `259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368`. The approved snapshot SHA-256 remains `9a7e74299ce21dadfaa7554e1d94d36e89f3de11110c9b50ada4c99d0f0d921d`.

### Day 2 manual lab observations

These items were observed manually in the isolated lab on Day 2. They are manual observations. They are not automated script-test results.

- Manual network construction of the namespace lab was completed.
- Endpoint-to-gateway ping tests for employee, server, and guest each succeeded: 3/3 packets, 0% loss.
- Employee-to-server was unreachable with no route. After default routes were configured and forwarding was left disabled, employee-to-server lost 3/3 packets.
- After temporary IPv4 forwarding, employee-to-server, guest-to-server, and guest-to-employee each succeeded: 3/3 packets, 0% loss.
- TCPDump in `aeg-fw` captured four ICMP events for an employee-to-server exchange: `fw-emp` IN request, `fw-srv` OUT request, `fw-srv` IN reply, `fw-emp` OUT reply. The filter received four packets and the kernel dropped zero.

Disabling IP forwarding prevented inter-endpoint routing in those manual checks. That result is not a firewall security policy. The firewall's own interface addresses may still be reachable from different zones. Guest-to-employee success with forwarding enabled was a routing sanity check, not an approved security policy.

### Day 2 files written on the Windows working copy

- Added `lab/setup.sh`, `lab/teardown.sh`, `lab/common.sh`, and `tests/baseline.sh`.
- Added `docs/architecture.md`, `docs/ai-contributions.md`, `PROJECT_STATUS.md`, and `README.md`.
- Revised those files after ChatGPT and Claude review to match in-namespace veth creation, identity-based ownership, stronger isolation and topology checks, and the documentation corrections above.
- Applied targeted corrections: restored the missing `ip` command in baseline route inspection, made namespace inspection failure distinct from absence, checked the firewall for unexpected IPv4 and IPv6 upstream routes, and made forwarding restoration report failure unless it succeeds.

The Day 2 networking baseline is complete.

### Day 3 files written on the Windows working copy

- Added `firewall/aegis.nft` with `table inet aegis`.
- Added `lab/apply-firewall.sh` to syntax-check and load that policy only inside `aeg-fw`.
- Added a `tests/baseline.sh` guard that refuses to run when a firewall policy is loaded.
- Applied ChatGPT review corrections so the ruleset matches the manually tested chain names, counters, and TCP/22 drop rule.
- Applied Claude review corrections: installed-chain JSON verification, namespace-list ID parsing, teardown preflight and unique remaining-state records, unique nftables rule comments, stateless root ruleset comparison, and post-install failure reporting.

The Day 4 validation suite and the Python analyzer were not implemented on Day 3.

### Day 4 files written on the Windows working copy

These files implement the Day 4 validation suite. The normal Day 4 validation milestone is complete. Interruption verification and weakened-policy testing are carried forward.

- Added `tests/validate-firewall.sh` as the Bash safety wrapper.
- Added `tests/firewall_validation.py` as the Python standard-library validation engine.
- Added `tests/expected_flows.json` as the declarative expected-flow list.
- Added `docs/validation.md` for methodology, usage, evidence, recovery, and limitations.
- Extracted shared topology, idle-namespace, and stateless-ruleset helpers into `lab/common.sh`.
- Updated `tests/baseline.sh` and `lab/apply-firewall.sh` to use the shared topology helpers.
- Prepared support for `firewall/aegis.approved.txt`. The snapshot was later established from the reviewed VM ruleset and reconstructed on Windows.
- Applied ChatGPT Day 4 review corrections for process identity, preflight enforcement, raw anti-spoof probes, classification, connection tracking, filtered captures, IPv6 reporting, and exact-byte snapshot comparison.

The Python analyzer was not implemented. Weakened-policy execution was not implemented.

### Day 5 Session 1 files written on the Windows working copy

These files implement the Day 5 Session 1 offline flow evaluator. Session 1 static evaluation and unit testing later succeeded in the isolated Ubuntu VM. At the time these Day 5 files were written, Day 6 structural risk checks and final reporting were not yet implemented. Day 6 later implemented and verified those checks.

- Added `analyzer/parser.py`, `analyzer/model.py`, `analyzer/evaluator.py`, and `analyzer/main.py`.
- Added the genuine VM-derived fixture `tests/fixtures/nftables-ruleset.json`.
- Added `tests/test_analyzer.py`.
- Added preliminary `docs/analyzer.md`.
- Applied ChatGPT Session 1 review corrections for unsupported-feature handling, ruleset-structure validation, packet semantics, input validation, tests, and the preliminary report.

The genuine fixture SHA-256 is `259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368`.

### Day 6 files written on the Windows working copy

These files implement bounded structural risk analysis and reporting. Day 6 Ubuntu verification later succeeded in the isolated Ubuntu VM.

- Added `analyzer/checks.py`.
- Updated `analyzer/model.py` with bounded `covers()`.
- Updated `analyzer/parser.py`, `analyzer/evaluator.py`, and `analyzer/main.py` for structural findings, JSON reporting, and nested-input handling.
- Expanded `tests/test_analyzer.py`.
- Updated `docs/analyzer.md`.
- Applied ChatGPT and Claude Day 6 review corrections in the same working copy.
- Applied the final targeted PREROUTING-safety and exclusive JSON-output corrections. Proven bypasses are WEAKNESS. Unproven safety is UNKNOWN.

The genuine ruleset fixture, expected flows, and approved firewall snapshot were not modified.

## Tests performed

### Day 2 prior manual observations (not script tests)

The Day 2 ping and TCPDump results above were recorded as manual observations only.

### Day 2 user-reported Ubuntu 24.04.5 LTS results

The following results were reported by the user from Ubuntu 24.04.5 LTS. They were not observed by the documentation update that recorded them. No packet counts, ping counts, command output, or runtime timestamps were provided beyond these statements.

- All four Bash scripts passed syntax validation.
- External VM networking was disconnected and administratively disabled during testing.
- Automated setup successfully created four namespaces and three veth pairs.
- All baseline connectivity checks passed.
- IPv4 forwarding was independently verified as disabled after testing.
- Automated teardown successfully removed all four namespaces, associated veth interfaces, and the `/run/aegis` state directory.
- Manual packet inspection demonstrated ICMP traffic entering and exiting the firewall namespace.

The manual packet-inspection statement is a manual observation. The setup, baseline, forwarding, and teardown statements are automated results reported by the user.

### Day 3 user-reported manual results

These Day 3 results were reported by the user. They are manual traffic-validation results. They are distinct from the later automation lifecycle and safety-check results.

- Day 3 baseline passed.
- Complete nftables syntax validation passed.
- Policy loaded successfully, with the VM root ruleset unchanged in the before/after comparison.
- The tested TCP flags expression was successfully syntax-checked, installed, and validated in Ubuntu. The approved allow rule uses `tcp flags & (fin | syn | rst | ack) == syn`. The installed ruleset displayed the equivalent as `tcp flags syn / fin,syn,rst,ack`.
- Employee TCP/443 succeeded twice.
- Employee TCP/22 and guest TCP/443 timed out with active listeners confirmed during initial testing.
- Final FORWARD counters: 2 new TCP/443 packets accepted, 22 established/related packets accepted, 13 TCP/22 packets dropped, 4 guest packets dropped.
- Packet capture showed five incoming TCP SYN packets on `fw-emp` and no observed matching outgoing packets on `fw-srv`.
- Forwarding restored to 0.
- Test listeners expired during later capture testing.
- The manual lab was successfully torn down and all four namespaces were removed.
- The manual ruleset, the active ruleset with counters, and the packet capture were preserved in the Ubuntu VM.

### Day 3 user-reported automation lifecycle and safety-check results

These results were reported by the user from the isolated Ubuntu 24.04.5 LTS VM. They are automation lifecycle and safety-check results. They are distinct from the earlier Day 3 manual traffic validation. They are not comprehensive automated traffic-validation results. No packet counts, ping counts, command output, SHA-256 values, file names, or runtime timestamps were provided beyond these statements.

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

ChatGPT and Claude reviews of the first Day 2 draft were received and the authorized corrections were applied. Claude later reported a reassessment of the revised Day 2 files at commit `4286193` with no corrections required. No separate ChatGPT reassessment of those revised Day 2 files is recorded.

Claude completed an independent Day 3 review. The authorized corrections were applied in this working copy. Any results Claude produced in a review container are not Aegis VM test evidence.

### Day 4 development static checks

These checks were performed on the Windows working copy during Day 4 implementation. They are not Ubuntu VM runtime results.

- Working tree started clean at commit `4286193`.
- Python 3.12 syntax compilation of `tests/firewall_validation.py` succeeded.
- `tests/expected_flows.json` parsed successfully and contains 31 unique flow IDs.
- Every expected counter comment in that JSON exists in `firewall/aegis.nft`.
- Bash syntax checks succeeded for `lab/common.sh`, `lab/setup.sh`, `lab/teardown.sh`, `lab/apply-firewall.sh`, `tests/baseline.sh`, and `tests/validate-firewall.sh`.
- `firewall/aegis.approved.txt` was confirmed absent.
- After the ChatGPT Day 4 review corrections, Python compilation, JSON parsing, counter-comment checks, and Bash syntax checks were repeated successfully.
- Claude completed an independent Day 4 implementation review in a disposable Ubuntu 6.8 scratch environment. Those results are not Aegis VM evidence. Claude reported that all 31 tests passed after a tcpdump capture-timing correction.
- Applied Claude's targeted Day 4 corrections: `tcpdump --immediate-mode`, safer report version lookups, cleanup signal handling, identity clearing, spoof-probe reply-check removal, and documentation updates.

No setup, teardown, baseline, installer, nftables, namespace, forwarding, or validation traffic commands were run on the Windows host during implementation.

### Day 4 user-reported normal validation results

These results were reported by the user from the isolated Aegis Ubuntu VM. They are actual Aegis VM evidence. They are distinct from Claude's independent scratch-environment results. Raw VM evidence remains in the original validation directories and has not been transferred into the Windows repository. No packet counts, ping counts, command output, or runtime timestamps were provided beyond these statements.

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

The normal Day 4 validation milestone is complete. These Day 4 results are actual Aegis VM traffic-validation evidence.

### Day 5 Session 1 Ubuntu results

These results were confirmed from actual Aegis Ubuntu VM screenshots reviewed by ChatGPT. They are Day 5 static evaluator and offline unit-test results performed inside Ubuntu. They are not Day 4 traffic-validation results. They are distinct from Claude's independent scratch-environment results. Raw Day 5 report files remain inside the VM and have not been transferred into the Windows repository.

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

The genuine ruleset fixture is unchanged.

Day 5 Session 1 is complete.

### Day 6 Ubuntu results

These results were confirmed from actual Aegis Ubuntu VM screenshots reviewed by ChatGPT on December 24, 2026. They are Day 6 static structural analysis and offline unit-test results performed inside Ubuntu. They are not Day 4 traffic-validation results. They are not Day 5 Session 1 results. They are distinct from Claude's independent scratch-environment verification, including the randomized 12,000-rule-pair coverage testing. Raw Day 6 report files remain inside the VM and have not been transferred into the Windows repository. This document does not reconstruct those files.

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

The genuine ruleset fixture is unchanged.

Day 6 mutation tests were offline tests against copied configurations. They were not live network experiments. The analyzer remains bounded to the documented Aegis policy subset. A clean report does not prove universal firewall security.

Day 6 Ubuntu verification is complete.

### Day 7 documentation checks

These checks were performed on the Windows working copy during Day 7 documentation work. They are file-integrity and documentation checks. They are not new Ubuntu VM runtime results, analyzer results, or unit-test results.

- Working tree started clean at commit `b89524003202cc97b5109c708ae3c17d8d580fa8`.
- Genuine fixture SHA-256 matched `259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368`. Fixture size remained 7,693 bytes.
- Approved snapshot SHA-256 matched `9a7e74299ce21dadfaa7554e1d94d36e89f3de11110c9b50ada4c99d0f0d921d`. Snapshot size remained 1,873 bytes.
- No usable Python interpreter was available on the Windows host. The analyzer and unit tests were not executed during Day 7 documentation work.
- No setup, teardown, baseline, installer, nftables, namespace, forwarding, or validation traffic commands were run.
- After the authorized review corrections, HEAD remained `b89524003202cc97b5109c708ae3c17d8d580fa8`. Only documentation files differed from that commit. Analyzer, lab, test, and firewall files matched Day 6. Markdown links resolved locally. `git diff --check` reported no whitespace errors.

### Claude Day 7 independent scratch-environment review

Claude's Day 7 review is independent scratch-environment evidence. These results are not new Aegis VM evidence. ChatGPT and Claude provisionally accepted the Day 7 documentation. There were zero Critical or High findings. Final acceptance remains with ChatGPT, Claude, and Ayaan.

Claude reported the following scratch-environment results on Python 3.12.3:

- 68/68 unit tests passed.
- 28/28 eligible static flows matched.
- 2/2 representative replies matched.
- Zero violations, weaknesses, or unknowns.
- Eight INFO findings.
- Focused mutation unittest successfully ran exactly one test.

Claude also reported Python 3.13 checks for valid JSON output, existing-output refusal, and the invalid-state detection limitation. Claude independently confirmed that removing either invalid-state drop rule separately from a copied configuration still produces a clean analyzer report with exit code 0.

### Claude Day 6 independent scratch-environment verification

Claude's independent scratch-environment verification is distinct from the actual Aegis VM results above. Scratch-environment results are not Aegis VM evidence.

- Claude reported that the pre-correction 48 unit tests passed in an independent scratch environment. That result does not cover the later review corrections.
- Claude reported that all 63 unit tests of the pre-final-correction revision passed in an independent scratch environment. That result does not cover the later PREROUTING-safety and exclusive-output corrections.
- Claude's final independent verification of the corrected revision reported 68/68 tests passed on Python 3.12.3, with zero skipped and exit code 0. That result is independent scratch-environment evidence. It is not actual Aegis VM evidence.
- Claude's independent scratch-environment verification included randomized 12,000-rule-pair coverage testing. That testing is not Aegis VM evidence.

## Unresolved issues

- Claude reported a Day 2 reassessment at commit `4286193` with no corrections required. No separate ChatGPT reassessment of the revised Day 2 files is recorded.
- Test listeners expired during later Day 3 capture testing.
- Day 4 Ctrl+C interruption verification was attempted, but execution and separate evidence were not confirmed.
- Live-connection anti-spoofing is not implemented.
- Weakened-policy runtime experiments remain pending.
- Day 5 Session 1 is complete. Day 6 structural analysis is implemented and verified.
- Day 6 Windows implementation work did not execute the analyzer or unit tests, because no usable Python interpreter was available on the Windows host. The later Ubuntu results above are the actual Day 6 Aegis VM evidence.
- Claude scratch-environment results remain distinct from actual Aegis VM evidence.
- `docs/learning-log.md` and `AI-USAGE.md` were not present in the working copy and were not created.
- Day 7 created `docs/security-requirements.md` and `docs/demo.md`. ChatGPT and Claude provisionally accepted the Day 7 documentation. Authorized documentation corrections were applied. Final acceptance remains with ChatGPT, Claude, and Ayaan.
- Day 7 documentation work did not rerun the analyzer, unit tests, or runtime validation.
- The analyzer parses `ct state invalid` but does not require either invalid-state drop rule through a dedicated structural check. Dedicated runtime invalid-state probes remain unimplemented.
- `SIGKILL` cannot be handled by the baseline cleanup traps.
- OUTPUT policy accept is an intentional MVP limitation.

## Next steps

1. Keep Day 3 results, Claude scratch-environment results, actual Day 4 Aegis VM traffic-validation results, actual Day 5 Session 1 Ubuntu static-evaluation results, and actual Day 6 Ubuntu structural-analysis results distinct.
2. Leave final Day 7 acceptance to ChatGPT, Claude, and Ayaan. Do not commit or push from this documentation work.
3. Carry forward Day 4 interruption verification. The attempted Ctrl+C test remains unconfirmed.
4. Carry forward live-connection anti-spoofing and weakened-policy runtime experiments.
5. Record any later actual results. Invented results are not acceptable. Raw Day 5 or Day 6 VM report files remain unreconstructed.
