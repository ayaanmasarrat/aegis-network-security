"""Bounded structural checks for the Aegis nftables subset.

Comments name rules. They do not prove what a rule matches. Every check
uses the shared model in analyzer.model.
"""

from analyzer.evaluator import Finding
from analyzer.model import (
    FALSE,
    TRUE,
    UNKNOWN,
    Condition,
    Packet,
    Rule,
    _rule_space,
    covers,
)


CONNTRACK_PRIO = -200
ENDPOINT_ZONES = ("employee", "server", "guest")
COUNTER_ONLY_DROPS = {
    ("input", "input-default-drop"),
    ("forward", "fwd-deny-invalid"),
    ("forward", "fwd-deny-22"),
    ("forward", "fwd-deny-guest"),
    ("forward", "fwd-deny-server"),
    ("forward", "fwd-default-drop"),
}


def run_checks(ruleset, flows_doc):
    """Return structural findings and extra incomplete-analysis reasons."""
    findings = []
    incomplete = []
    topology = flows_doc.get("topology") or {}

    findings.extend(_check_chain_policies(ruleset))
    output_findings, output_incomplete = _check_output_chain(ruleset)
    findings.extend(output_findings)
    incomplete.extend(output_incomplete)
    anti_findings, anti_incomplete = _check_anti_spoofing(ruleset, topology)
    findings.extend(anti_findings)
    incomplete.extend(anti_incomplete)
    ipv6_findings, ipv6_incomplete = _check_ipv6_order(ruleset)
    findings.extend(ipv6_findings)
    incomplete.extend(ipv6_incomplete)
    accept_findings, accept_incomplete = _check_accept_rules(ruleset, topology)
    findings.extend(accept_findings)
    incomplete.extend(accept_incomplete)
    findings.extend(_check_tcp_443(ruleset, topology))
    shadow_findings, shadow_incomplete = _check_shadowing(ruleset)
    findings.extend(shadow_findings)
    incomplete.extend(shadow_incomplete)
    findings.extend(_info_limitations(ruleset))

    if ruleset.globally_unsupported:
        for finding in findings:
            finding.provisional = True
        if not any(item.kind == "UNKNOWN" for item in findings):
            findings.append(
                Finding(
                    "UNKNOWN",
                    "structure:unsupported",
                    "unsupported or unresolved ruleset semantics prevent a complete structural analysis",
                    provenance="structural",
                    provisional=True,
                )
            )
            incomplete.append("structural analysis incomplete because the ruleset is unsupported")
    return findings, incomplete


def _check_chain_policies(ruleset):
    findings = []
    for name in ("input", "forward"):
        chain = ruleset.chains.get(name)
        if chain is None:
            findings.append(
                Finding(
                    "UNKNOWN",
                    "structure:%s-policy" % name,
                    "required chain %s is missing" % name,
                    chain=name,
                    provenance="structural",
                )
            )
            continue
        if chain.policy != "drop":
            findings.append(
                Finding(
                    "WEAKNESS",
                    "structure:%s-policy" % name,
                    "%s default policy is %s; INPUT and FORWARD must default-drop even when a final explicit drop exists"
                    % (name, chain.policy),
                    chain=name,
                    provenance="structural",
                )
            )
    prerouting = ruleset.chain_by_hook("prerouting")
    if prerouting is not None and prerouting.prio is not None and prerouting.prio >= CONNTRACK_PRIO:
        findings.append(
            Finding(
                "WEAKNESS",
                "structure:anti-spoof-order",
                "anti-spoofing chain priority %s is not before connection tracking"
                % prerouting.prio,
                chain=prerouting.name,
                provenance="structural",
            )
        )
    return findings


def _check_anti_spoofing(ruleset, topology):
    findings = []
    incomplete = []
    chain = ruleset.chain_by_hook("prerouting")
    if chain is None:
        findings.append(
            Finding(
                "UNKNOWN",
                "structure:anti-spoof",
                "prerouting chain is missing, so anti-spoofing cannot be verified",
                provenance="structural",
            )
        )
        return findings, ["missing prerouting chain"]

    bypass_findings, bypass_incomplete = _check_prerouting_accepts(chain, topology)
    findings.extend(bypass_findings)
    incomplete.extend(bypass_incomplete)

    for zone in ENDPOINT_ZONES:
        info = topology.get(zone) or {}
        iface = info.get("firewall_interface")
        address = info.get("address")
        if not iface or not address:
            findings.append(
                Finding(
                    "UNKNOWN",
                    "structure:anti-spoof-%s" % zone,
                    "topology is missing the %s interface or address" % zone,
                    provenance="structural",
                )
            )
            incomplete.append("anti-spoofing topology incomplete for %s" % zone)
            continue
        unused = _unused_same_subnet(address)
        foreign = "10.10.99.10" if zone == "employee" else "192.0.2.10"
        zone_ok = True
        for spoof_address in (unused, foreign):
            packet = Packet(
                nfproto="ipv4",
                iifname=iface,
                saddr=spoof_address,
                daddr=info.get("gateway"),
                protocol="icmp",
                icmp_type="echo-request",
                ct_state="new",
                oif_known=False,
            )
            outcome = _first_match(chain, packet)
            if outcome["status"] == "UNKNOWN":
                zone_ok = False
                findings.append(
                    Finding(
                        "UNKNOWN",
                        "structure:anti-spoof-%s" % zone,
                        "could not evaluate anti-spoofing for %s source %s: %s"
                        % (zone, spoof_address, outcome["detail"]),
                        chain=outcome.get("chain"),
                        comment=outcome.get("comment"),
                        position=outcome.get("position"),
                        provenance="structural",
                    )
                )
                incomplete.append("unresolved anti-spoofing evaluation for %s" % zone)
                continue
            zone_rule = _zone_anti_spoof_rule(chain, iface)
            if outcome["verdict"] != "drop":
                zone_ok = False
                cited = zone_rule or outcome.get("rule")
                findings.append(
                    Finding(
                        "WEAKNESS",
                        "structure:anti-spoof-%s" % zone,
                        "IPv4 source %s on %s is not dropped by anti-spoofing; decided by %s"
                        % (spoof_address, iface, outcome["detail"]),
                        chain=cited.chain if cited else (outcome.get("chain") or chain.name),
                        comment=cited.comment if cited else outcome.get("comment"),
                        position=cited.position if cited else outcome.get("position"),
                        provenance="structural",
                    )
                )
                continue
            rule = outcome.get("rule")
            if rule is None or not _precise_anti_spoof_rule(rule, iface, address, chain.prio):
                zone_ok = False
                cited = rule or zone_rule
                findings.append(
                    Finding(
                        "WEAKNESS",
                        "structure:anti-spoof-%s" % zone,
                        "anti-spoofing drop for %s is not a precise host restriction on %s source %s"
                        % (zone, iface, address),
                        chain=cited.chain if cited else chain.name,
                        comment=cited.comment if cited else None,
                        position=cited.position if cited else None,
                        provenance="structural",
                    )
                )
        if zone_ok:
            continue
    return findings, incomplete


def _zone_anti_spoof_rule(chain, iface):
    for rule in chain.rules:
        packet = Packet(
            nfproto="ipv4",
            iifname=iface,
            saddr="192.0.2.10",
            protocol="icmp",
            icmp_type="echo-request",
            ct_state="new",
            oif_known=False,
        )
        if rule.matches(packet, chain.prio) is TRUE:
            return rule
    return None


def _canonical_anti_spoof_rule(iface, address):
    return Rule(
        chain="anti_spoof",
        comment="canonical-anti-spoof",
        position=0,
        conditions=[
            Condition("iifname", "==", iface),
            Condition("ip_saddr", "!=", address),
        ],
        verdict="drop",
    )


def _precise_anti_spoof_rule(rule, iface, address, chain_prio):
    if rule.unsupported or rule.verdict != "drop":
        return False
    canonical = _canonical_anti_spoof_rule(iface, address)
    if covers(rule, canonical, chain_prio) is not TRUE:
        return False
    if covers(canonical, rule, chain_prio) is not TRUE:
        return False
    legit = Packet(
        nfproto="ipv4",
        iifname=iface,
        saddr=address,
        protocol="icmp",
        icmp_type="echo-request",
        ct_state="new",
        oif_known=False,
    )
    return rule.matches(legit, chain_prio) is FALSE


def _check_prerouting_accepts(chain, topology):
    findings = []
    incomplete = []
    for rule in chain.rules:
        if rule.verdict != "accept":
            continue
        bypass = _prerouting_accept_bypass(chain, rule, topology)
        if bypass is TRUE:
            findings.append(
                Finding(
                    "WEAKNESS",
                    "structure:prerouting-accept",
                    "PREROUTING accept on %s bypasses later anti-spoofing drops" % rule.label(),
                    chain=rule.chain,
                    comment=rule.comment,
                    position=rule.position,
                    provenance="structural",
                )
            )
        elif bypass is UNKNOWN:
            findings.append(
                Finding(
                    "UNKNOWN",
                    "structure:prerouting-accept",
                    "could not determine whether PREROUTING accept %s bypasses anti-spoofing"
                    % rule.label(),
                    chain=rule.chain,
                    comment=rule.comment,
                    position=rule.position,
                    provenance="structural",
                )
            )
            incomplete.append("unresolved prerouting accept check on %s" % rule.label())
    return findings, incomplete


def _prerouting_accept_bypass(chain, accept_rule, topology):
    saw_unknown = False
    saw_bypass = False
    for zone in ENDPOINT_ZONES:
        info = topology.get(zone) or {}
        iface = info.get("firewall_interface")
        address = info.get("address")
        if not iface or not address:
            return UNKNOWN
        for spoof_address in (_unused_same_subnet(address), "192.0.2.10"):
            packet = Packet(
                nfproto="ipv4",
                iifname=iface,
                saddr=spoof_address,
                daddr=info.get("gateway"),
                protocol="icmp",
                icmp_type="echo-request",
                ct_state="new",
                oif_known=False,
            )
            reached_accept = False
            for rule in chain.rules:
                matched = rule.matches(packet, chain.prio)
                if matched is FALSE:
                    continue
                if matched is UNKNOWN:
                    saw_unknown = True
                    break
                if rule is accept_rule or (
                    rule.position == accept_rule.position and rule.comment == accept_rule.comment
                ):
                    reached_accept = True
                    saw_bypass = True
                break
            if reached_accept:
                return TRUE
    if saw_unknown:
        return UNKNOWN
    if saw_bypass:
        return TRUE
    return FALSE if _accept_proven_safe(chain, accept_rule, topology) else UNKNOWN


def _accept_proven_safe(chain, accept_rule, topology):
    """Prove spoofed packets are impossible or already dropped."""
    if accept_rule.unsupported:
        return False

    for zone in ENDPOINT_ZONES:
        info = topology[zone]
        spoofed = _canonical_anti_spoof_rule(
            info["firewall_interface"],
            info["address"],
        )

        overlap = _pattern_rule(
            chain.name,
            "overlap",
            accept_rule.conditions + spoofed.conditions,
        )

        space = _rule_space(overlap, chain.prio)

        if space is UNKNOWN:
            return False

        if space["empty"]:
            continue

        if not any(
            rule.verdict == "drop"
            and rule.position < accept_rule.position
            and covers(rule, overlap, chain.prio) is TRUE
            for rule in chain.rules
        ):
            return False

    return True


def _check_ipv6_order(ruleset):
    findings = []
    incomplete = []
    for name in ("input", "forward"):
        chain = ruleset.chains.get(name)
        if chain is None:
            continue
        ipv6_drop = None
        for rule in chain.rules:
            complete = _complete_ipv6_drop(rule)
            if complete is UNKNOWN:
                findings.append(
                    Finding(
                        "UNKNOWN",
                        "structure:%s-ipv6" % name,
                        "could not determine whether %s drops all IPv6 packets" % rule.label(),
                        chain=rule.chain,
                        comment=rule.comment,
                        position=rule.position,
                        provenance="structural",
                    )
                )
                incomplete.append("unresolved IPv6 drop check on %s" % name)
                continue
            if complete is TRUE:
                ipv6_drop = rule
                break
        if ipv6_drop is None:
            findings.append(
                Finding(
                    "WEAKNESS",
                    "structure:%s-ipv6" % name,
                    "%s has no complete IPv6 drop before later accept rules" % name,
                    chain=name,
                    provenance="structural",
                )
            )
            continue
        for rule in chain.rules:
            if rule.position >= ipv6_drop.position or rule.verdict != "accept":
                continue
            matches_ipv6 = _rule_can_match_ipv6(rule)
            if matches_ipv6 is UNKNOWN:
                findings.append(
                    Finding(
                        "UNKNOWN",
                        "structure:%s-ipv6" % name,
                        "could not determine whether %s can accept IPv6 before the IPv6 drop"
                        % rule.label(),
                        chain=rule.chain,
                        comment=rule.comment,
                        position=rule.position,
                        provenance="structural",
                    )
                )
                incomplete.append("unresolved IPv6 accept-order check on %s" % name)
            elif matches_ipv6 is TRUE:
                findings.append(
                    Finding(
                        "WEAKNESS",
                        "structure:%s-ipv6" % name,
                        "IPv6 drop %s does not precede accept %s"
                        % (ipv6_drop.label(), rule.label()),
                        chain=rule.chain,
                        comment=rule.comment,
                        position=rule.position,
                        provenance="structural",
                    )
                )
    return findings, incomplete


def _complete_ipv6_drop(rule):
    if rule.unsupported:
        return UNKNOWN
    if rule.verdict != "drop":
        return FALSE
    canonical = Rule(
        chain=rule.chain,
        comment="canonical-ipv6-drop",
        position=0,
        conditions=[Condition("nfproto", "==", "ipv6")],
        verdict="drop",
    )
    covered = covers(rule, canonical, 0)
    if covered is UNKNOWN:
        return UNKNOWN
    return TRUE if covered is TRUE else FALSE


def _rule_can_match_ipv6(rule):
    if rule.unsupported:
        return UNKNOWN
    for condition in rule.conditions:
        if condition.unsupported:
            return UNKNOWN
        if condition.kind == "nfproto" and condition.op == "==" and condition.value == "ipv4":
            return FALSE
        if condition.kind == "nfproto" and condition.op == "!=" and condition.value == "ipv6":
            return FALSE
        if condition.kind in ("ip_saddr", "ip_daddr", "icmp_type"):
            return FALSE
    return TRUE


def _check_accept_rules(ruleset, topology, flows_doc=None):
    findings = []
    incomplete = []
    authorized = _authorized_accepts(topology)
    for chain_name in ("input", "forward"):
        chain = ruleset.chains.get(chain_name)
        if chain is None:
            continue
        for rule in chain.rules:
            if rule.verdict != "accept":
                continue
            if rule.unsupported:
                findings.append(
                    Finding(
                        "UNKNOWN",
                        "structure:accept-%s-%s" % (chain_name, rule.position),
                        "unsupported accept %s cannot be compared with authorized traffic"
                        % rule.label(),
                        chain=rule.chain,
                        comment=rule.comment,
                        position=rule.position,
                        provenance="structural",
                    )
                )
                incomplete.append("unsupported accept rule %s" % rule.label())
                continue
            permitted = _accept_is_authorized(rule, authorized, chain.prio)
            if permitted is UNKNOWN:
                findings.append(
                    Finding(
                        "UNKNOWN",
                        "structure:accept-%s-%s" % (chain_name, rule.position),
                        "could not prove whether accept %s stays within authorized traffic"
                        % rule.label(),
                        chain=rule.chain,
                        comment=rule.comment,
                        position=rule.position,
                        provenance="structural",
                    )
                )
                incomplete.append("unresolved accept authorization for %s" % rule.label())
            elif permitted is FALSE:
                findings.append(
                    Finding(
                        "WEAKNESS",
                        "structure:accept-%s-%s" % (chain_name, rule.position),
                        "accept %s is unapproved or broader than the authorized traffic requirements"
                        % rule.label(),
                        chain=rule.chain,
                        comment=rule.comment,
                        position=rule.position,
                        provenance="structural",
                    )
                )
    return findings, incomplete


def _authorized_accepts(topology):
    patterns = [
        _pattern_rule(
            "input",
            "authorized-loopback",
            [Condition("iifname", "==", "lo")],
        ),
        _pattern_rule(
            "input",
            "authorized-established",
            [Condition("ct_state", "in", ["established", "related"])],
        ),
        _pattern_rule(
            "forward",
            "authorized-established",
            [Condition("ct_state", "in", ["established", "related"])],
        ),
    ]
    for zone in ENDPOINT_ZONES:
        info = topology.get(zone) or {}
        patterns.append(
            _pattern_rule(
                "input",
                "authorized-icmp-%s" % zone,
                [
                    Condition("iifname", "==", info.get("firewall_interface")),
                    Condition("ip_saddr", "==", info.get("address")),
                    Condition("ip_daddr", "==", info.get("gateway")),
                    Condition("icmp_type", "==", "echo-request"),
                ],
            )
        )
    employee = topology.get("employee") or {}
    server = topology.get("server") or {}
    patterns.append(
        _pattern_rule(
            "forward",
            "authorized-443",
            [
                Condition("iifname", "==", employee.get("firewall_interface")),
                Condition("oifname", "==", server.get("firewall_interface")),
                Condition("ip_saddr", "==", employee.get("address")),
                Condition("ip_daddr", "==", server.get("address")),
                Condition("tcp_dport", "==", 443),
                Condition("ct_state", "in", "new"),
                Condition("tcp_flags", "==", (["fin", "syn", "rst", "ack"], "syn")),
            ],
        )
    )
    return patterns


def _pattern_rule(chain, comment, conditions):
    return Rule(chain=chain, comment=comment, position=0, conditions=conditions, verdict="accept")


def _accept_is_authorized(rule, authorized, chain_prio):
    saw_unknown = False
    for pattern in authorized:
        if pattern.chain != rule.chain:
            continue
        covered = covers(pattern, rule, chain_prio)
        if covered is TRUE:
            return TRUE
        if covered is UNKNOWN:
            saw_unknown = True
    if saw_unknown:
        return UNKNOWN
    return FALSE


def _ct_states(rule):
    states = None
    for condition in rule.conditions:
        if condition.kind != "ct_state" or condition.unsupported:
            continue
        parsed = _state_set(condition.value)
        if parsed is None:
            return None
        if condition.op in ("==", "in"):
            states = parsed if states is None else states & parsed
        elif condition.op == "!=":
            universe = {"new", "established", "related", "invalid", "untracked"}
            current = universe if states is None else states
            states = current - parsed
    return states


def _state_set(value):
    if isinstance(value, dict) and "set" in value:
        return _state_set(value["set"])
    if isinstance(value, list):
        found = set()
        for item in value:
            parsed = _state_set(item)
            if parsed is None:
                return None
            found.update(parsed)
        return found
    if isinstance(value, str):
        return {value}
    return None


def _check_tcp_443(ruleset, topology):
    findings = []
    chain = ruleset.chains.get("forward")
    if chain is None:
        return findings
    employee = topology.get("employee") or {}
    server = topology.get("server") or {}
    packet = Packet(
        nfproto="ipv4",
        iifname=employee.get("firewall_interface"),
        oifname=server.get("firewall_interface"),
        saddr=employee.get("address"),
        daddr=server.get("address"),
        protocol="tcp",
        dport=443,
        ct_state="new",
        tcp_flags={"syn"},
        oif_known=True,
    )
    matching = []
    for rule in chain.rules:
        if rule.verdict != "accept":
            continue
        matched = rule.matches(packet, chain.prio)
        if matched is TRUE:
            matching.append(rule)
        elif matched is UNKNOWN:
            findings.append(
                Finding(
                    "UNKNOWN",
                    "structure:tcp-443",
                    "could not evaluate whether %s accepts employee-to-server TCP/443" % rule.label(),
                    chain=rule.chain,
                    comment=rule.comment,
                    position=rule.position,
                    provenance="structural",
                )
            )
    if not matching:
        findings.append(
            Finding(
                "WEAKNESS",
                "structure:tcp-443",
                "no FORWARD accept matches employee-to-server TCP/443 with a new initiating SYN",
                chain="forward",
                provenance="structural",
            )
        )
        return findings
    required = {
        "iifname": employee.get("firewall_interface"),
        "oifname": server.get("firewall_interface"),
        "saddr": employee.get("address"),
        "daddr": server.get("address"),
    }
    for rule in matching:
        missing = _missing_443_constraints(rule, required)
        if missing:
            findings.append(
                Finding(
                    "WEAKNESS",
                    "structure:tcp-443",
                    "TCP/443 accept %s is missing required constraints: %s"
                    % (rule.label(), ", ".join(missing)),
                    chain=rule.chain,
                    comment=rule.comment,
                    position=rule.position,
                    provenance="structural",
                )
            )
    return findings


def _missing_443_constraints(rule, required):
    missing = []
    if not _has_exact(rule, "iifname", required["iifname"]):
        missing.append("inbound interface %s" % required["iifname"])
    if not _has_exact(rule, "oifname", required["oifname"]):
        missing.append("outbound interface %s" % required["oifname"])
    if not _has_exact_ip(rule, "ip_saddr", required["saddr"]):
        missing.append("source address %s" % required["saddr"])
    if not _has_exact_ip(rule, "ip_daddr", required["daddr"]):
        missing.append("destination address %s" % required["daddr"])
    if not _has_exact(rule, "tcp_dport", 443):
        missing.append("TCP destination port 443")
    states = _ct_states(rule)
    if states != {"new"}:
        missing.append("new connection state")
    if not _has_syn_only(rule):
        missing.append("initiating SYN")
    return missing


def _has_exact(rule, kind, value):
    for condition in rule.conditions:
        if condition.kind != kind or condition.unsupported:
            continue
        if condition.op in ("==", "in") and _scalar_or_singleton(condition.value) == value:
            return True
        if condition.op in ("==", "in") and _set_equals(condition.value, value):
            return True
    return False


def _has_exact_ip(rule, kind, address):
    for condition in rule.conditions:
        if condition.kind != kind or condition.op not in ("==", "in") or condition.unsupported:
            continue
        if _exact_ipv4(condition.value) == address:
            return True
    return False


def _has_syn_only(rule):
    for condition in rule.conditions:
        if condition.kind != "tcp_flags" or condition.unsupported or condition.op != "==":
            continue
        value = condition.value
        if not isinstance(value, tuple) or len(value) != 2:
            continue
        mask_names, expected = value
        mask = set(mask_names if isinstance(mask_names, list) else [mask_names])
        want = set(expected if isinstance(expected, list) else [expected])
        if mask == {"fin", "syn", "rst", "ack"} and want == {"syn"}:
            return True
    return False


def _check_shadowing(ruleset):
    findings = []
    incomplete = []
    for chain in ruleset.chains.values():
        rules = chain.rules
        for index, earlier in enumerate(rules):
            for later in rules[index + 1 :]:
                covered = covers(earlier, later, chain.prio)
                if covered is UNKNOWN:
                    if earlier.unsupported or later.unsupported:
                        continue
                    findings.append(
                        Finding(
                            "UNKNOWN",
                            "structure:shadow-%s-%s" % (chain.name, later.position),
                            "could not prove whether %s covers %s" % (earlier.label(), later.label()),
                            chain=later.chain,
                            comment=later.comment,
                            position=later.position,
                            provenance="structural",
                        )
                    )
                    incomplete.append("unresolved shadowing check on %s" % later.label())
                    continue
                if covered is not TRUE:
                    continue
                if earlier.verdict == later.verdict:
                    findings.append(
                        Finding(
                            "INFO",
                            "structure:shadow-%s-%s" % (chain.name, later.position),
                            "%s is shadowed by earlier %s with the same verdict"
                            % (later.label(), earlier.label()),
                            chain=later.chain,
                            comment=later.comment,
                            position=later.position,
                            provenance="structural",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            "WEAKNESS",
                            "structure:shadow-%s-%s" % (chain.name, later.position),
                            "%s is shadowed by earlier %s with verdict %s"
                            % (later.label(), earlier.label(), earlier.verdict),
                            chain=later.chain,
                            comment=later.comment,
                            position=later.position,
                            provenance="structural",
                        )
                    )
    return findings, incomplete


def _check_output_chain(ruleset):
    findings = []
    incomplete = []
    output = ruleset.chains.get("output")
    if output is None:
        findings.append(
            Finding(
                "UNKNOWN",
                "structure:output-policy",
                "OUTPUT chain is missing",
                chain="output",
                provenance="structural",
            )
        )
        return findings, ["OUTPUT chain is missing"]
    if output.policy == "accept" and not output.rules:
        findings.append(
            Finding(
                "INFO",
                "structure:output-policy",
                "OUTPUT default accept is an explicitly documented MVP limitation",
                chain="output",
                provenance="structural",
            )
        )
        return findings, incomplete
    findings.append(
        Finding(
            "UNKNOWN",
            "structure:output-policy",
            "OUTPUT configuration is outside the supported MVP analysis",
            chain="output",
            comment=output.rules[0].comment if output.rules else None,
            position=output.rules[0].position if output.rules else None,
            provenance="structural",
        )
    )
    incomplete.append("OUTPUT configuration is outside the supported MVP analysis")
    return findings, incomplete


def _info_limitations(ruleset):
    findings = []
    prerouting = ruleset.chain_by_hook("prerouting")
    if prerouting is not None and prerouting.policy == "accept":
        findings.append(
            Finding(
                "INFO",
                "structure:prerouting-policy",
                "PREROUTING default accept is intentional; anti-spoofing uses explicit drop rules",
                chain=prerouting.name,
                provenance="structural",
            )
        )
    for chain in ruleset.chains.values():
        for rule in chain.rules:
            if (rule.chain, rule.comment) in COUNTER_ONLY_DROPS and rule.verdict == "drop":
                findings.append(
                    Finding(
                        "INFO",
                        "structure:counter-drop-%s-%s" % (rule.chain, rule.position),
                        "explicit drop %s is retained for counter visibility and is not treated as a weakness"
                        % rule.label(),
                        chain=rule.chain,
                        comment=rule.comment,
                        position=rule.position,
                        provenance="structural",
                    )
                )
    return findings


def _first_match(chain, packet):
    for rule in chain.rules:
        matched = rule.matches(packet, chain.prio)
        if matched is FALSE:
            continue
        if matched is UNKNOWN:
            return {
                "status": "UNKNOWN",
                "detail": "could not evaluate %s" % rule.label(),
                "chain": rule.chain,
                "comment": rule.comment,
                "position": rule.position,
                "verdict": None,
                "rule": rule,
            }
        return {
            "status": "decided",
            "detail": rule.label(),
            "chain": rule.chain,
            "comment": rule.comment,
            "position": rule.position,
            "verdict": rule.verdict,
            "rule": rule,
        }
    return {
        "status": "decided",
        "detail": "%s policy %s" % (chain.name, chain.policy),
        "chain": chain.name,
        "comment": None,
        "position": None,
        "verdict": chain.policy,
        "rule": None,
    }


def _unused_same_subnet(address):
    parts = address.split(".")
    if len(parts) != 4:
        return address
    host = "99" if parts[3] != "99" else "98"
    return ".".join(parts[:3] + [host])


def _exact_ipv4(value):
    if isinstance(value, dict) and "prefix" in value:
        prefix = value["prefix"]
        if prefix.get("len") == 32:
            return prefix.get("addr")
        return None
    if isinstance(value, str):
        return value
    return None


def _scalar_or_singleton(value):
    if isinstance(value, dict) and "set" in value:
        return _scalar_or_singleton(value["set"])
    if isinstance(value, list) and len(value) == 1:
        return _scalar_or_singleton(value[0])
    if isinstance(value, dict) and "range" in value:
        bounds = value["range"]
        if isinstance(bounds, list) and len(bounds) == 2 and bounds[0] == bounds[1]:
            return bounds[0]
        return None
    return value


def _set_equals(value, expected):
    scalar = _scalar_or_singleton(value)
    return scalar == expected
