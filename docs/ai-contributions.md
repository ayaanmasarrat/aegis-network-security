# AI contributions

## Day 3 milestone (2026-12-22)

An AI coding assistant drafted the Day 3 firewall files in the local Aegis repository working copy.

### What the assistant did

- Read the existing Day 2 files before making changes.
- Stopped the first Day 3 attempt because no tested TCP flag mask was recorded.
- After the user supplied the tested flags expression, created `firewall/aegis.nft` and `lab/apply-firewall.sh`.
- Added a `tests/baseline.sh` guard that refuses to run when a firewall policy is loaded.
- Updated `README.md`, `PROJECT_STATUS.md`, `docs/architecture.md`, and this contribution log.
- Recorded user-reported Day 3 manual results only, at the time when the new automation had not yet been executed.
- Applied ChatGPT Day 3 review corrections: matched the manually tested ruleset, displayed the installed Aegis table, verified forwarding without rewriting sysctls, added `*.nft` LF attributes, and recorded the manual teardown and preserved VM artifacts.
- Applied Claude Day 3 review corrections: verified installed Aegis chains from nftables JSON with the Python standard library, recognized namespace-list lines that include an assigned ID, preflighted teardown namespaces and running processes, wrote each remaining teardown namespace at most once, added unique counted-rule comments, compared the root ruleset with `nft -s`, and reported that a post-install failure may leave the policy installed.
- Updated documentation to record user-reported Day 3 automation lifecycle and safety-check results from the isolated Ubuntu 24.04.5 LTS VM. The assistant did not rerun the scripts for that documentation update.

### Reviews

- Claude independent review: completed for the Day 3 files. Required corrections were applied in this revision.
- Any results Claude produced in a review container are not Aegis VM test evidence.

### What the assistant did not do

- Did not run setup, teardown, baseline, apply-firewall, nftables, or other networking commands.
- Did not stage, commit, push, pull, merge, or publish Git changes.
- Did not implement the Day 4 validation suite or the Python analyzer.
- Did not invent a TCP flag mask; the recorded allow rule uses the user-supplied expression.

### Test status

The assistant did not execute the Day 3 scripts. The user reported these automation lifecycle and safety-check results from the isolated Ubuntu 24.04.5 LTS VM:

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

These results are distinct from the earlier user-reported Day 3 manual traffic validation recorded in `PROJECT_STATUS.md`. Claude container results, if any, are not Aegis VM test evidence. Comprehensive automated traffic validation, IPv6 testing, anti-spoofing testing, the Day 4 validation suite, and the Python analyzer remain pending.

## Day 2 milestone (2026-12-21)

An AI coding assistant drafted and later revised the Day 2 lab files in the local Aegis repository working copy.

### What the assistant did

- Inspected the existing working copy and wrote the first Day 2 draft.
- Revised the Day 2 files after review:
  - create veth pairs directly inside namespaces
  - record and verify namespace identities in a root-controlled state file
  - preserve ownership records when cleanup is incomplete
  - strengthen isolation checks, including inspection failures and extra routing tables
  - require `status=complete` and a topology validation phase before forwarding tests
  - require 3/3 ping replies, distinguish packet loss from execution errors, and handle `SIGINT`/`SIGTERM`
  - add shared `lab/common.sh` helpers and namespace-scoped `sysctl` commands
- Applied later targeted corrections: missing `ip` in baseline route inspection, namespace inspection failure versus absence, firewall IPv4/IPv6 upstream-route checks, and explicit forwarding-restoration failure handling.
- Corrected the documentation:
  - manual construction, pings, and TCPDump observations occurred on Day 2
  - disabled forwarding is not a firewall security policy
  - firewall interface addresses may remain reachable across zones
  - guest-to-employee forwarding checks are routing sanity checks, not an approved policy
- Updated `PROJECT_STATUS.md`, `docs/architecture.md`, and this contribution log to record user-reported Ubuntu 24.04.5 LTS results. The assistant did not rerun the scripts for that documentation update.
- Prepared first-commit documentation: added `README.md`, replaced the personal absolute working-copy path in this log with a repository-relative description, and distinguished the completed networking baseline from unimplemented firewall policy and the Python analyzer.

### Reviews

- ChatGPT architecture and teaching review: completed for the Day 2 draft. Required documentation and lab-safety corrections were applied in this revision.
- Claude independent review: completed for the Day 2 draft. Required implementation corrections were applied in this revision.
- Review of the revised files: pending

### What the assistant did not do

- Did not run `lab/setup.sh`, `lab/teardown.sh`, `lab/common.sh`, or `tests/baseline.sh`.
- Did not create network namespaces, veth pairs, routes, or firewall changes.
- Did not stage, commit, push, pull, merge, or publish Git changes.
- Did not implement nftables policy or the Python analyzer.
- Did not create `AI-USAGE.md` or other unspecified documents beyond the requested Day 2 files and `README.md`.
- Did not invent packet counts, ping counts, command output, or runtime timestamps for the user-reported VM results.

### Test status

The assistant did not execute the Day 2 scripts. The user reported these Ubuntu 24.04.5 LTS results:

- All four Bash scripts passed syntax validation.
- External VM networking was disconnected and administratively disabled during testing.
- Automated setup successfully created four namespaces and three veth pairs.
- All baseline connectivity checks passed.
- IPv4 forwarding was independently verified as disabled after testing.
- Automated teardown successfully removed all four namespaces, associated veth interfaces, and the `/run/aegis` state directory.
- Manual packet inspection demonstrated ICMP traffic entering and exiting the firewall namespace.

Manual packet inspection is recorded as a manual observation. The setup, baseline, forwarding, and teardown statements are recorded as user-reported automated results. Firewall policy enforcement and the Python analyzer remain unimplemented.

Human review is still required before these files are treated as accepted project work. The user remains responsible for reviewing the files and performing any Git operations.
