"""Build packets from expected flows and walk nftables chains."""

from analyzer.model import CONNTRACK_PRIO, FALSE, TRUE, UNKNOWN, Packet


RUNTIME_ONLY_KINDS = {"snapshot", "ipv6-forward"}


class FlowResult:
    def __init__(
        self,
        flow_id,
        status,
        verdict=None,
        chain=None,
        comment=None,
        detail="",
        position=None,
        expected_verdict=None,
        expected_chain=None,
        expected_comment=None,
        provisional=False,
        reply=False,
    ):
        self.flow_id = flow_id
        self.status = status
        self.verdict = verdict
        self.chain = chain
        self.comment = comment
        self.detail = detail
        self.position = position
        self.expected_verdict = expected_verdict
        self.expected_chain = expected_chain
        self.expected_comment = expected_comment
        self.provisional = provisional
        self.reply = reply


class Finding:
    def __init__(
        self,
        kind,
        flow_id,
        detail,
        chain=None,
        comment=None,
        position=None,
        provenance="flow",
        provisional=False,
    ):
        self.kind = kind
        self.flow_id = flow_id
        self.detail = detail
        self.chain = chain
        self.comment = comment
        self.position = position
        self.provenance = provenance
        self.provisional = provisional


def evaluate_flows(ruleset, flows_doc):
    topology = flows_doc["topology"]
    results = []
    findings = []
    incomplete = list(ruleset.incomplete_reasons)

    for flow in flows_doc["flows"]:
        flow_id = flow.get("id", "(missing id)")
        kind = flow.get("kind")
        if kind in RUNTIME_ONLY_KINDS:
            results.append(FlowResult(flow_id, "NOT ANALYZED", detail="outside static analysis"))
            continue
        try:
            packet = build_packet(flow, topology)
        except ValueError as exc:
            results.append(FlowResult(flow_id, "UNKNOWN", detail=str(exc), provisional=True))
            findings.append(Finding("UNKNOWN", flow_id, str(exc)))
            incomplete.append("unresolved flow %s" % flow_id)
            continue

        outcome = evaluate_packet(ruleset, packet, flow)
        _attach_expected(outcome, flow, reply=False)
        if ruleset.globally_unsupported:
            outcome.provisional = True
        results.append(outcome)
        findings.extend(_compare_flow(flow, outcome, reply=False))
        if outcome.status == "UNKNOWN":
            incomplete.append("unresolved flow %s" % flow_id)

        if flow.get("established_counter"):
            try:
                reply = build_reply_packet(flow, topology, packet)
            except ValueError as exc:
                reply_id = flow_id + " reply"
                results.append(
                    FlowResult(reply_id, "UNKNOWN", detail=str(exc), provisional=True, reply=True)
                )
                findings.append(Finding("UNKNOWN", reply_id, str(exc), provenance="flow"))
                incomplete.append("unresolved reply for %s" % flow_id)
                continue
            reply_outcome = evaluate_packet(ruleset, reply, flow, reply=True)
            reply_outcome.flow_id = flow_id + " reply"
            reply_outcome.reply = True
            _attach_expected(reply_outcome, flow, reply=True)
            if ruleset.globally_unsupported:
                reply_outcome.provisional = True
            results.append(reply_outcome)
            findings.extend(_compare_reply(flow, reply_outcome))
            if reply_outcome.status == "UNKNOWN":
                incomplete.append("unresolved reply for %s" % flow_id)

    for reason in ruleset.incomplete_reasons:
        if reason not in incomplete:
            incomplete.append(reason)
    if ruleset.globally_unsupported:
        for result in results:
            if result.status != "NOT ANALYZED":
                result.provisional = True
    return results, findings, incomplete


def build_packet(flow, topology):
    kind = flow.get("kind")
    dest_zone = (flow.get("destination") or {}).get("zone")
    interfaces = flow.get("firewall_interfaces") or {}
    source = flow.get("source") or {}
    destination = flow.get("destination") or {}
    source_zone = topology.get(source.get("zone")) or {}
    dest_zone_info = topology.get(dest_zone) or {}
    iifname = interfaces.get("in") or source_zone.get("firewall_interface")
    oifname = interfaces.get("out")
    if dest_zone != "firewall" and not oifname:
        oifname = dest_zone_info.get("firewall_interface")
    if not iifname:
        raise ValueError("flow is missing the inbound firewall interface")

    if kind == "ipv6-input":
        return Packet(
            nfproto="ipv6",
            iifname=iifname,
            oifname=oifname,
            protocol="ipv6-icmp",
            icmp_type="echo-request",
            ct_state="new",
            oif_known=False,
        )

    if kind == "spoof":
        saddr = flow.get("spoof_address")
    else:
        saddr = source_zone.get("address") or source.get("address")
    if dest_zone == "firewall":
        daddr = destination.get("address")
    else:
        daddr = dest_zone_info.get("address") or destination.get("address")
    if not saddr or not daddr:
        raise ValueError("flow is missing an IPv4 address")
    if dest_zone != "firewall" and not oifname:
        raise ValueError("forwarded flow is missing the outbound firewall interface")

    protocol = flow.get("protocol")
    packet = Packet(
        nfproto="ipv4",
        iifname=iifname,
        oifname=oifname,
        saddr=saddr,
        daddr=daddr,
        protocol=protocol,
        dport=flow.get("port") or destination.get("port"),
        ct_state="new",
        sport=flow["source_port"] if "source_port" in flow else UNKNOWN,
        oif_known=False,
    )
    if protocol in ("icmp",) or kind in ("ping", "spoof"):
        packet.protocol = "icmp"
        packet.icmp_type = "echo-request"
        packet.dport = None
    if protocol == "tcp":
        packet.tcp_flags = {"syn"}
    return packet


def build_reply_packet(flow, topology, first):
    destination = flow.get("destination") or {}
    reply_dport = first.sport
    reply = Packet(
        nfproto=first.nfproto,
        iifname=first.oifname,
        oifname=first.iifname,
        saddr=first.daddr,
        daddr=first.saddr,
        protocol=first.protocol,
        sport=first.dport,
        dport=reply_dport,
        ct_state="established",
        tcp_flags={"syn", "ack"} if first.protocol == "tcp" else None,
        oif_known=False,
    )
    if not reply.iifname or not reply.oifname:
        raise ValueError("reply packet is missing swapped interfaces")
    if destination.get("zone") == "firewall":
        raise ValueError("reply packet requested for a firewall-local flow")
    return reply


def evaluate_packet(ruleset, packet, flow, reply=False):
    prerouting = ruleset.chain_by_hook("prerouting")
    packet.oif_known = False
    first = _walk_chain(prerouting, packet)
    if first["status"] == "UNKNOWN":
        ruleset.incomplete_reasons.append("unresolved prerouting evaluation")
        if first.get("stage_unsupported"):
            ruleset.incomplete_reasons.append("prerouting stage condition is outside the supported model")
            ruleset.globally_unsupported = True
        return FlowResult(
            flow.get("id"),
            "UNKNOWN",
            detail=first["detail"],
            chain=first["chain"],
            comment=first["comment"],
            position=first.get("position"),
        )
    if first["verdict"] == "drop":
        return FlowResult(
            flow.get("id"),
            "decided",
            verdict="deny",
            chain=first["chain"],
            comment=first["comment"],
            detail=first["detail"],
            position=first.get("position"),
        )

    dest_zone = (flow.get("destination") or {}).get("zone")
    if reply:
        hook = "forward"
    elif dest_zone == "firewall":
        hook = "input"
    else:
        hook = "forward"
    packet.oif_known = hook == "forward"
    chain = ruleset.chain_by_hook(hook)
    second = _walk_chain(chain, packet)
    if second["status"] == "UNKNOWN":
        if second.get("stage_unsupported"):
            ruleset.incomplete_reasons.append("stage-specific condition is outside the supported model")
            ruleset.globally_unsupported = True
        return FlowResult(
            flow.get("id"),
            "UNKNOWN",
            detail=second["detail"],
            chain=second["chain"],
            comment=second["comment"],
            position=second.get("position"),
        )
    verdict = "allow" if second["verdict"] == "accept" else "deny"
    return FlowResult(
        flow.get("id"),
        "decided",
        verdict=verdict,
        chain=second["chain"],
        comment=second["comment"],
        detail=second["detail"],
        position=second.get("position"),
    )


def _walk_chain(chain, packet):
    if chain is None:
        return {
            "status": "UNKNOWN",
            "detail": "required chain is missing",
            "chain": None,
            "comment": None,
            "verdict": None,
            "position": None,
        }
    for rule in chain.rules:
        matched = rule.matches(packet, chain.prio)
        if matched is FALSE:
            continue
        if matched is UNKNOWN:
            detail = "could not evaluate %s" % rule.label()
            if not packet.oif_known and any(condition.kind == "oifname" for condition in rule.conditions):
                detail = "outbound interface is not established for %s" % rule.label()
            stage_unsupported = (not packet.oif_known and any(condition.kind == "oifname" for condition in rule.conditions)) or (
                chain.prio is not None
                and chain.prio <= CONNTRACK_PRIO
                and any(condition.kind == "ct_state" for condition in rule.conditions)
            )
            return {
                "status": "UNKNOWN",
                "detail": detail,
                "chain": rule.chain,
                "comment": rule.comment,
                "verdict": None,
                "position": rule.position,
                "stage_unsupported": stage_unsupported,
            }
        if rule.verdict == "drop":
            return {
                "status": "decided",
                "detail": rule.label(),
                "chain": rule.chain,
                "comment": rule.comment,
                "verdict": "drop",
                "position": rule.position,
            }
        if rule.verdict == "accept":
            return {
                "status": "decided",
                "detail": rule.label(),
                "chain": rule.chain,
                "comment": rule.comment,
                "verdict": "accept",
                "position": rule.position,
            }
        return {
            "status": "UNKNOWN",
            "detail": "unsupported verdict on %s" % rule.label(),
            "chain": rule.chain,
            "comment": rule.comment,
            "verdict": None,
            "position": rule.position,
        }
    policy_verdict = chain.policy
    if policy_verdict not in ("accept", "drop"):
        return {
            "status": "UNKNOWN",
            "detail": "unsupported policy on chain %s" % chain.name,
            "chain": chain.name,
            "comment": None,
            "verdict": None,
        }
    return {
        "status": "decided",
        "detail": "%s policy %s" % (chain.name, policy_verdict),
        "chain": chain.name,
        "comment": None,
        "verdict": policy_verdict,
        "position": None,
    }


def _attach_expected(outcome, flow, reply):
    if reply:
        counter = flow.get("established_counter") or {}
        outcome.expected_verdict = "allow"
    else:
        counter = flow.get("counter") or {}
        outcome.expected_verdict = flow.get("expected")
    outcome.expected_chain = counter.get("chain")
    outcome.expected_comment = counter.get("comment")


def _compare_flow(flow, outcome, reply):
    findings = []
    flow_id = flow.get("id")
    if outcome.status == "UNKNOWN":
        findings.append(Finding("UNKNOWN", flow_id, outcome.detail, outcome.chain, outcome.comment))
        return findings
    expected = flow.get("expected")
    expected_counter = flow.get("counter") or {}
    if outcome.verdict != expected:
        findings.append(
            Finding(
                "VIOLATION",
                flow_id,
                "expected %s, evaluated %s, decided by %s/%s"
                % (expected, outcome.verdict, outcome.chain, outcome.comment or "policy"),
                outcome.chain,
                outcome.comment,
            )
        )
        return findings
    if expected_counter:
        if outcome.chain != expected_counter.get("chain") or outcome.comment != expected_counter.get("comment"):
            findings.append(
                Finding(
                    "WEAKNESS",
                    flow_id,
                    "expected rule %s/%s, decided by %s/%s"
                    % (
                        expected_counter.get("chain"),
                        expected_counter.get("comment"),
                        outcome.chain,
                        outcome.comment or "policy",
                    ),
                    outcome.chain,
                    outcome.comment,
                )
            )
    return findings


def _compare_reply(flow, outcome):
    findings = []
    flow_id = flow.get("id") + " reply"
    expected_counter = flow.get("established_counter") or {}
    if outcome.status == "UNKNOWN":
        findings.append(Finding("UNKNOWN", flow_id, outcome.detail, outcome.chain, outcome.comment))
        return findings
    if outcome.verdict != "allow":
        findings.append(
            Finding(
                "VIOLATION",
                flow_id,
                "reply packet expected allow, evaluated %s, decided by %s/%s"
                % (outcome.verdict, outcome.chain, outcome.comment or "policy"),
                outcome.chain,
                outcome.comment,
            )
        )
        return findings
    if outcome.chain != expected_counter.get("chain") or outcome.comment != expected_counter.get("comment"):
        findings.append(
            Finding(
                "WEAKNESS",
                flow_id,
                "reply packet expected rule %s/%s, decided by %s/%s"
                % (
                    expected_counter.get("chain"),
                    expected_counter.get("comment"),
                    outcome.chain,
                    outcome.comment or "policy",
                ),
                outcome.chain,
                outcome.comment,
            )
        )
    return findings
