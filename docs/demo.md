# Aegis demonstration runbook

This runbook is a two-to-three-minute technical demonstration of the frozen Aegis lab. It uses offline analyzer commands and previously recorded runtime evidence.

Keep three evidence types separate while presenting:

- **Historical runtime evidence**: Day 4 Aegis VM validation, including 31/31 on the second and third runs. Those 31 scenarios are 28 traffic probes, 2 policy snapshot comparisons, and 1 IPv6 forwarding configuration check.
- **Current static analysis**: a live offline analyzer run against the genuine fixture, if Python is available.
- **Live offline test results**: a live unit-test or mutation-test run in the demonstration environment. Day 6 recorded 68/68 in the Aegis Ubuntu VM. A new demonstration run is a new offline test result for that environment.

Do not modify `tests/fixtures/nftables-ruleset.json`. Do not apply or execute a weakened live firewall policy. Do not invent screenshots or terminal transcripts.

## Preparation

1. Before rehearsal, place a verified copy of the frozen repository in the isolated Ubuntu VM.
2. Run every command from the repository root.
3. Confirm integrity before the demonstration:

```text
sha256sum tests/fixtures/nftables-ruleset.json firewall/aegis.approved.txt
wc -c tests/fixtures/nftables-ruleset.json firewall/aegis.approved.txt
```

Expected values:

- `tests/fixtures/nftables-ruleset.json`: SHA-256 `259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368`, 7,693 bytes
- `firewall/aegis.approved.txt`: SHA-256 `9a7e74299ce21dadfaa7554e1d94d36e89f3de11110c9b50ada4c99d0f0d921d`, 1,873 bytes

4. Have these documents ready: [README.md](../README.md), [architecture.md](architecture.md), [security-requirements.md](security-requirements.md), [validation.md](validation.md), [analyzer.md](analyzer.md), [../PROJECT_STATUS.md](../PROJECT_STATUS.md).
5. Prefer the isolated Ubuntu VM with Python 3.12.3 for live analyzer commands. The Windows working copy used for Day 7 documentation had no usable Python interpreter.
6. If the demonstration includes historical runtime evidence, show recorded Day 4 summaries. A full live runtime sequence is longer than this time box and must stay inside the isolated VM.

## Timed outline

| Time | Segment | What to show |
| --- | --- | --- |
| 0:00–0:30 | Problem and topology | README introduction, physical topology diagram, and inter-zone policy matrix |
| 0:30–1:15 | Approved-policy analyzer | Offline command and documented clean-report fields |
| 1:15–2:00 | Offline mutation test | One existing unit test against a copied configuration |
| 2:00–2:40 | Historical runtime evidence | Day 4 31/31 record, with the first-run ERROR kept visible |
| 2:40–3:00 | Scope | OUTPUT accept, pending runtime experiments, analyzer bounds |

## Segment 1: problem and topology

Say that Aegis places employee, server, and guest namespaces behind `aeg-fw`, and that the only approved forwarded service is employee-to-server TCP/443.

Show the README physical topology diagram and the policy matrix. Point to:

- `aeg-emp` `10.10.10.10` via `fw-emp`
- `aeg-srv` `10.10.20.10` via `fw-srv`
- `aeg-gst` `10.10.30.10` via `fw-gst`
- all six directional inter-zone paths, with new employee-to-server TCP/443 allowed and the other five new paths denied
- established/related return traffic accepted by FORWARD
- anti-spoofing on each firewall ingress interface

If asked whether disabled forwarding is the security policy, use the Day 2 note in [architecture.md](architecture.md): disabled forwarding is the idle routing state.

## Segment 2: approved-policy analyzer demonstration

Run only offline analysis:

```text
python3 -m analyzer.main
```

Optional JSON form:

```text
python3 -m analyzer.main --json
```

Expected fields, from the Day 6 Aegis VM analyzer record and from the current report format in `analyzer/main.py`:

- Heading `Static analysis, no traffic sent`
- `ruleset_sha256` equal to the genuine fixture checksum above
- `provisional: no`
- `eligible_flows: 28`
- `excluded_runtime_only: 3`
- `matched: 28`
- `flow_violations: 0`
- `flow_weaknesses: 0`
- `flow_unknowns: 0`
- `reply_packets: 2`
- `reply_matched: 2`
- `reply_violations: 0`
- `reply_weaknesses: 0`
- `reply_unknowns: 0`
- `structural_violations: 0`
- `structural_weaknesses: 0`
- `structural_unknowns: 0`
- `structural_info: 8`
- `exit_code: 0`
- `NOT ANALYZED` lines for `policy-snapshot-match`, `policy-snapshot-match-final`, and `ipv6-forwarding-disabled`

Day 6 recorded analyzer exit code 0, 28/28 eligible flows, 2/2 replies, zero provisional results, eight informational structural findings, and no network traffic. Evidence directory: `~/aegis-day6/`. Report SHA-256 values are in [analyzer.md](analyzer.md).

If a live run is performed, record the actual output. Compare it with the Day 6 record. A new live run is current static analysis. It does not replace the Day 6 VM evidence.

The report uses FLOW, VIOLATION, WEAKNESS, INFO, UNKNOWN, and NOT ANALYZED. PASS and FAIL belong to the Day 4 runtime suite.

## Segment 3: focused offline mutation-test demonstration

Use the existing unit test. It copies the fixture in memory and widens the employee anti-spoof match. The genuine fixture file stays unchanged.

```text
python3 -B -m unittest discover -s tests -p 'test_analyzer.py' -k test_employee_anti_spoof_widened_to_slash_24_is_weakness -v
```

What this test checks, from `tests/test_analyzer.py`:

- The copied employee anti-spoof rule is widened from host `10.10.10.10` to prefix `10.10.10.0/24`.
- The analyzer reports a structural WEAKNESS `structure:anti-spoof-employee`.
- The unused same-subnet spoof flow is still denied, and the deciding rule is no longer `spoof-deny-emp`.
- The analyzer exit code for that mutated copy is 1.

The mutated analyzer report is expected to contain a WEAKNESS and analyzer exit code 1. The unittest succeeds because that weakness was correctly detected.

Required live result if the test is run:

- exactly `Ran 1 test`
- `ok`
- successful unittest exit code 0

Record the actual unittest output. Do not paste a reconstructed transcript.

This is an offline mutation test against a copied configuration. It is the same class of check as the Day 6 unit tests. It is not a live firewall experiment.

Optional full suite, if time remains after the demo:

```text
python3 -B -m unittest discover -s tests -p 'test_analyzer.py' -v
```

Day 6 recorded 68/68 unit tests in 0.175 seconds with exit code 0. A new full-suite run is a new offline test result for that environment.

### Temporary copy

If a copied file is needed instead of the in-memory unit test, copy the fixture to a new path outside the repository fixture location, edit only the copy, and point the analyzer at the copy:

```text
python3 -m analyzer.main --ruleset <path-to-temporary-copy> --flows tests/expected_flows.json
```

Confirm the genuine fixture checksum again after the demonstration. Do not write the copy over `tests/fixtures/nftables-ruleset.json`, `firewall/aegis.nft`, or `firewall/aegis.approved.txt`.

## Segment 4: historical runtime evidence

Show the Day 4 record in [validation.md](validation.md) or [../PROJECT_STATUS.md](../PROJECT_STATUS.md):

- Approved snapshot SHA-256 `9a7e74299ce21dadfaa7554e1d94d36e89f3de11110c9b50ada4c99d0f0d921d`
- First run: 30 PASS, 0 FAIL, 1 ERROR, 0 SKIP. The employee-to-server UDP/443 probe subprocess exceeded its deadline. The exact cause was not confirmed.
- Second run: 31 PASS, 0 FAIL, 0 ERROR, 0 SKIP
- Third run: 31 PASS, 0 FAIL, 0 ERROR, 0 SKIP
- Those 31 scenarios are 28 traffic probes, 2 policy snapshot comparisons, and 1 IPv6 forwarding configuration check
- Cleanup restored IPv4 forwarding to zero
- Raw VM evidence remains in the original validation directories

If a live runtime demonstration is required, use the isolated VM sequence in the README and [validation.md](validation.md). That sequence is outside this two-to-three-minute analyzer demo. Keep VM networking disconnected. Do not run those scripts on the Windows host.

## Fallback if live execution is unavailable

Use this path when Python, the VM, or a projector session cannot run commands:

1. Open [README.md](../README.md) and walk through the purpose, diagrams, policy overview, and verified-results table.
2. Open [security-requirements.md](security-requirements.md) and show one mapped requirement, for example SR-POL-3 or SR-POL-14.
3. Open [analyzer.md](analyzer.md) and read the Day 6 Ubuntu results and evidence checksums.
4. Open `tests/test_analyzer.py` at `test_employee_anti_spoof_widened_to_slash_24_is_weakness` and explain the copied-configuration mutation and the expected WEAKNESS.
5. Open [validation.md](validation.md) and read the Day 4 31/31 record, including the first-run ERROR.
6. State that the fallback used recorded evidence and source code. No live command output was produced in that session.

Do not fabricate screenshots, checksums, or terminal output for the fallback.

## After the demonstration

Repeat the integrity checks:

```text
sha256sum tests/fixtures/nftables-ruleset.json firewall/aegis.approved.txt
wc -c tests/fixtures/nftables-ruleset.json firewall/aegis.approved.txt
```

- Leave `firewall/aegis.nft`, `firewall/aegis.approved.txt`, and `tests/expected_flows.json` unchanged.
- If a live analyzer or unit-test run occurred, store that output separately from the Day 4, Day 5, and Day 6 VM evidence directories.
- If a live runtime sequence occurred, follow teardown and the recovery notes in [validation.md](validation.md).

## Out of scope for this demo

- Loading a weakened policy into `aeg-fw`
- Weakened-policy runtime experiments
- Live-connection anti-spoofing
- Treating Day 6 offline mutation tests as live network results
- Treating Claude scratch-environment results as Aegis VM evidence
