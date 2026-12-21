# Project status

Last updated: 2026-12-21 (America/Chicago)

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

The Day 2 networking baseline is complete. nftables firewall policy and the Python analyzer were not implemented.

## Tests performed

### Prior manual observations (not script tests)

The Day 2 ping and TCPDump results above were recorded as manual observations only.

### User-reported Ubuntu 24.04.5 LTS results

The following results were reported by the user from Ubuntu 24.04.5 LTS. They were not observed by the documentation update that recorded them. No packet counts, ping counts, command output, or runtime timestamps were provided beyond these statements.

- All four Bash scripts passed syntax validation.
- External VM networking was disconnected and administratively disabled during testing.
- Automated setup successfully created four namespaces and three veth pairs.
- All baseline connectivity checks passed.
- IPv4 forwarding was independently verified as disabled after testing.
- Automated teardown successfully removed all four namespaces, associated veth interfaces, and the `/run/aegis` state directory.
- Manual packet inspection demonstrated ICMP traffic entering and exiting the firewall namespace.

The manual packet-inspection statement is a manual observation. The setup, baseline, forwarding, and teardown statements are automated results reported by the user.

Firewall policy enforcement and the Python analyzer remain unimplemented.

ChatGPT and Claude reviews of the first Day 2 draft were received and the authorized corrections were applied. A review of the revised files is still pending.

## Unresolved issues

- Review of the revised Day 2 files is pending.
- nftables policy is not started.
- Python analyzer is not started.
- `docs/security-requirements.md`, `docs/learning-log.md`, and `AI-USAGE.md` were not present in the working copy and were not created in this milestone.
- `SIGKILL` cannot be handled by the baseline cleanup traps.

## Next steps

1. Review the revised Day 2 files.
2. Keep later security work inside the isolated Ubuntu VM.
3. After a reviewed baseline, plan nftables policy as a later milestone.
4. Do not treat unimplemented firewall policy or the Python analyzer as complete.
