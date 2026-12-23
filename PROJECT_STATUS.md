# Project status

Last updated: 2026-12-22 (America/Chicago)

## Completed work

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

The Day 4 validation suite and the Python analyzer were not implemented.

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

ChatGPT and Claude reviews of the first Day 2 draft were received and the authorized corrections were applied. A review of the revised Day 2 files is still pending.

Claude completed an independent Day 3 review. The authorized corrections were applied in this working copy. Any results Claude produced in a review container are not Aegis VM test evidence.

Comprehensive automated traffic validation, IPv6 testing, anti-spoofing testing, and the Python analyzer remain pending.

## Unresolved issues

- Review of the revised Day 2 files is pending.
- Comprehensive automated traffic validation remains pending.
- IPv6 testing remains pending.
- Anti-spoofing testing remains pending.
- Test listeners expired during later Day 3 capture testing.
- Day 4 validation suite is not started.
- Python analyzer is not started.
- `docs/security-requirements.md`, `docs/learning-log.md`, and `AI-USAGE.md` were not present in the working copy and were not created.
- `SIGKILL` cannot be handled by the baseline cleanup traps.
- OUTPUT policy accept is an intentional MVP limitation.

## Next steps

1. Keep the Day 3 automation lifecycle and safety-check results distinct from the earlier manual traffic validation.
2. Comprehensive automated traffic validation, IPv6 testing, and anti-spoofing testing remain pending.
3. Record any later actual results. Do not invent results.
4. Do not treat the Day 4 validation suite or the Python analyzer as complete.
