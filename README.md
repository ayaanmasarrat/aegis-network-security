# Aegis

Aegis is an isolated Linux network lab that segments employee, server, and guest zones behind one nftables firewall. The only approved forwarded service is employee-to-server TCP/443. Runtime probes and an offline analyzer check that policy against a recorded expected-flow list.

Aegis combines network segmentation, reproducible runtime policy validation, and explainable offline risk analysis to verify not only whether traffic is allowed or denied, but also why.

The security problem is lateral movement on a small internal network. A guest host, a server-initiated connection, or a spoofed source address should not reach another zone. Disabled IP forwarding alone is a routing idle state. The firewall policy is what enforces the zone restrictions.

This repository is a learning and demonstration project. It is bounded to one lab topology, one policy, and a documented subset of nftables.

## Verified results

These figures are previously recorded Aegis Ubuntu VM results. Day 7 documentation work did not rerun them.

| Check | Result | Evidence type |
| --- | --- | --- |
| Runtime validation | 31/31 scenarios | Day 4 Aegis VM, second and third runs: 28 traffic probes, 2 policy snapshot comparisons, and 1 IPv6 forwarding configuration check |
| Static flow evaluation | 28/28 eligible flows | Day 5 and Day 6 offline analyzer |
| Representative TCP replies | 2/2 | Day 5 and Day 6 offline analyzer |
| Analyzer unit tests | 68/68 | Day 6 Aegis VM offline tests |

The first Day 4 run recorded 30 PASS and 1 ERROR on the employee-to-server UDP/443 probe. The later two runs recorded 31/31. Details, checksums, and remaining unconfirmed tests are in [PROJECT_STATUS.md](PROJECT_STATUS.md), [docs/validation.md](docs/validation.md), and [docs/analyzer.md](docs/analyzer.md).

## Architecture

Three endpoint namespaces connect only through `aeg-fw`. Each endpoint uses `eth0` and a default gateway on the matching firewall interface. `aeg-fw` has no upstream gateway and no default route.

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

Additional restrictions:

- Allow each endpoint to ping its own firewall gateway.
- Deny employee TCP/22, other employee-to-server ports and protocols, inter-zone ICMP, and unsolicited TCP to the firewall.
- Drop IPv4 packets whose source address does not match the arriving zone.
- Drop IPv6 in INPUT and FORWARD.

Addresses, ownership records, and installer behavior are in [docs/architecture.md](docs/architecture.md).

## Key engineering capabilities

- Isolated namespace lab with identity-checked setup and teardown
- nftables policy loaded only inside `aeg-fw`
- Human-approved stateless snapshot comparison before and after runtime tests
- Runtime validation with listeners, named counters, and selected packet captures
- Offline analyzer for a documented nftables subset: parse, evaluate, structural checks, terminal and JSON reports
- Offline unit tests, including mutation tests against copied configurations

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

The analyzer reads exported JSON. It does not load nftables or send packets. An allow result means the exported policy permits that packet. Routing, forwarding, and destination services still need runtime evidence.

Example: widening the employee anti-spoof rule to a `/24` in a copied configuration produces a structural WEAKNESS and analyzer exit code 1, even though a later rule still denies the tested packet.

## Firewall policy

`firewall/aegis.nft` defines `table inet aegis` for `aeg-fw`:

- `anti_spoof` PREROUTING drops IPv4 source-address mismatches on `fw-emp`, `fw-srv`, and `fw-gst`.
- INPUT default drop. Drop IPv6 and invalid packets. Allow loopback, established/related traffic, and ICMP echo requests from each endpoint to its own gateway.
- FORWARD default drop. Drop IPv6 and invalid packets. Allow established/related traffic. Allow employee-to-server TCP/443 with `tcp flags & (fin | syn | rst | ack) == syn`. Counted drops cover TCP/22, guest traffic, server-initiated traffic, and remaining forwards.
- OUTPUT policy accept is an intentional MVP limitation.

`lab/apply-firewall.sh` syntax-checks and loads that file inside `aeg-fw`, then verifies the installed base chains from nftables JSON.

The implemented runtime spoof probes originated only from the employee zone. Server and guest anti-spoofing are covered by static structural checks.

Requirement mapping is in [docs/security-requirements.md](docs/security-requirements.md).

## Offline analyzer quick start

These commands are offline analysis. They do not create namespaces, load nftables, or send packets.

Prerequisites:

- Python 3.12, the verified version. Day 5 and Day 6 Ubuntu runs used Python 3.12.3.
- A checkout of this repository, with commands run from the repository root.
- The Python standard library only. No extra packages are required.

```text
python3 -m analyzer.main
python3 -m analyzer.main --json
python3 -B -m unittest discover -s tests -p 'test_analyzer.py' -v
```

Default inputs:

- `tests/fixtures/nftables-ruleset.json` — genuine VM-derived export, SHA-256 `259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368`
- `tests/expected_flows.json`

A clean analyzer report uses exit code 0. Confirmed violations or weaknesses use exit code 1. Incomplete analysis uses exit code 2. Input errors use exit code 3. Usage, semantics, and limitations are in [docs/analyzer.md](docs/analyzer.md).

A two-to-three-minute walkthrough is in [docs/demo.md](docs/demo.md).

## Isolated VM runtime instructions

Run lab scripts only inside the isolated Ubuntu 24.04 VM. Keep them off the Windows host.

Prerequisites:

- Ubuntu 24.04 LTS in an isolated VirtualBox VM
- Root or `sudo`
- Bash, `iproute2` (`ip`), `nftables` (`nft`), `conntrack`, Python 3.12, `ping`, `tcpdump`, `sysctl`, and `sha256sum`
- External VM networking disconnected and administratively disabled during testing
- No connected external interface, no non-loopback host address, and no external IPv4 or IPv6 route
- Host-network and global firewall settings left unchanged

From the repository root, after the VM is isolated:

```text
sudo bash lab/setup.sh
sudo bash tests/baseline.sh
sudo bash lab/apply-firewall.sh
sudo bash tests/validate-firewall.sh
sudo bash lab/teardown.sh
```

Run `tests/baseline.sh` before loading the firewall policy. After the policy is loaded, baseline refuses to run.

Day 4 validation requires the human-reviewed `firewall/aegis.approved.txt` established from the installed VM ruleset. Snapshot SHA-256: `9a7e74299ce21dadfaa7554e1d94d36e89f3de11110c9b50ada4c99d0f0d921d`. See [docs/validation.md](docs/validation.md).

The offline analyzer commands above are a separate path. They do not replace this runtime sequence.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Topology, isolation, scripts, and historical architecture notes |
| [docs/security-requirements.md](docs/security-requirements.md) | Requirements mapped to controls, runtime tests, and static checks |
| [docs/validation.md](docs/validation.md) | Day 4 runtime methodology, matrix, evidence, and limitations |
| [docs/analyzer.md](docs/analyzer.md) | Offline analyzer usage, semantics, evidence, and limitations |
| [docs/demo.md](docs/demo.md) | Short technical demonstration runbook |
| [docs/ai-contributions.md](docs/ai-contributions.md) | Project ownership and AI usage |
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Milestone history, verified results, and unresolved items |

## Scope and limitations

- Temporary Python listeners used in validation are lab probes. They are not real SSH or TLS servers.
- OUTPUT policy accept is an intentional MVP limitation.
- IPv6 forwarding was verified by configuration inspection. Forwarded IPv6 traffic was not used as that evidence.
- Live-connection anti-spoofing is unimplemented. Implemented runtime spoof probes originated only from the employee zone and cover unused and mismatched source addresses on new probes.
- Weakened-policy runtime experiments remain pending. Day 6 mutation tests changed copied configurations offline.
- Day 4 Ctrl+C interruption verification was attempted. Execution and separate evidence were not confirmed.
- The analyzer covers a documented nftables subset. A clean report is evidence about that subset and the recorded expected flows.
- Raw Day 4, Day 5, and Day 6 VM artifacts remain in the Ubuntu VM. This repository records the confirmed summaries and checksums.

## Project ownership

I directed the development of Aegis, operated the isolated Ubuntu environment, and verified the recorded results. ChatGPT provided architectural guidance and technical mentorship, Cursor assisted with implementation and documentation, and Claude performed independent technical review. I retained responsibility for engineering decisions, validation, and final project acceptance.
