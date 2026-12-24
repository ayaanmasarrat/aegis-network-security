"""Read nftables JSON and expected-flow input for the bounded Aegis subset."""

import ipaddress
import json

from analyzer.model import CONNTRACK_PRIO, Chain, Condition, Rule, Ruleset


class InputError(Exception):
    """The ruleset or flow file cannot be used."""


INCOMPLETE_EXPR_KEYS = {"jump", "goto"}
INCOMPLETE_OBJECT_KEYS = {
    "set",
    "map",
    "element",
    "flowtable",
    "counter",
    "quota",
    "limit",
    "synproxy",
    "secmark",
    "ct helper",
    "ct timeout",
    "ct expectation",
}
REQUIRED_CHAINS = {
    "anti_spoof": {"hook": "prerouting", "prio": -300, "type": "filter"},
    "input": {"hook": "input", "prio": 0, "type": "filter"},
    "forward": {"hook": "forward", "prio": 0, "type": "filter"},
    "output": {"hook": "output", "prio": 0, "type": "filter"},
}
ALLOWED_HOOKS = {"prerouting", "input", "forward", "output"}
CT_STATES = {"new", "established", "related", "invalid", "untracked"}
ICMP_TYPES = {
    "echo-reply",
    "destination-unreachable",
    "echo-request",
    "time-exceeded",
}
TCP_FLAGS = {"fin", "syn", "rst", "ack"}
RUNTIME_ONLY_KINDS = {"snapshot", "ipv6-forward"}
EVALUATED_KINDS = {"tcp", "udp", "ping", "spoof", "ipv6-input"}
ENDPOINT_ZONES = ("employee", "server", "guest")


def load_json_file(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle, parse_constant=_reject_json_constant)
    except FileNotFoundError as exc:
        raise InputError("File not found: %s" % path) from exc
    except json.JSONDecodeError as exc:
        raise InputError("Malformed JSON in %s: %s" % (path, exc)) from exc
    except UnicodeDecodeError as exc:
        raise InputError("Could not decode %s as UTF-8." % path) from exc
    except OSError as exc:
        raise InputError("Could not read %s: %s" % (path, exc)) from exc
    except ValueError as exc:
        raise InputError("Malformed JSON in %s: %s" % (path, exc)) from exc
    except RecursionError as exc:
        raise InputError("JSON in %s is nested too deeply." % path) from exc


def _reject_json_constant(value):
    raise ValueError("unsupported JSON constant %s" % value)


def parse_ruleset(data):
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        raise InputError("nftables JSON has an unexpected structure.")
    if not data["nftables"]:
        raise InputError("nftables JSON contains no objects.")
    try:
        return _parse_ruleset_body(data)
    except InputError:
        raise
    except RecursionError as exc:
        raise InputError("nftables JSON is nested too deeply.") from exc
    except (TypeError, KeyError, AttributeError, ValueError) as exc:
        raise InputError("nftables JSON has an unexpected nested structure.") from exc


def _parse_ruleset_body(data):

    ruleset = Ruleset()
    tables = []
    pending_rules = []

    for item in data["nftables"]:
        if not isinstance(item, dict) or len(item) != 1:
            _mark_incomplete(ruleset, "unrecognized nftables object")
            continue
        kind = next(iter(item))
        body = item[kind]
        if kind != "metainfo" and not isinstance(body, dict):
            _mark_incomplete(ruleset, "malformed %s object" % kind)
            continue
        if kind == "metainfo":
            continue
        if kind == "table":
            tables.append(body)
            continue
        if kind == "chain":
            _add_chain(ruleset, body)
            continue
        if kind == "rule":
            pending_rules.append(body)
            continue
        _mark_incomplete(ruleset, "unsupported object: %s" % kind)

    if not tables:
        raise InputError("nftables JSON contains no table.")
    if len(tables) > 1:
        _mark_incomplete(ruleset, "second table")
    table = tables[0]
    if not isinstance(table, dict):
        raise InputError("nftables table object is malformed.")
    if "flags" in table:
        _mark_incomplete(ruleset, "table flags")
    ruleset.table_family = table.get("family")
    ruleset.table_name = table.get("name")
    if ruleset.table_family != "inet" or ruleset.table_name != "aegis":
        _mark_incomplete(ruleset, "unexpected table")
    extra_table_keys = set(table) - {"family", "name", "handle", "flags"}
    if extra_table_keys:
        _mark_incomplete(ruleset, "unsupported table fields")

    if not ruleset.chains:
        raise InputError("nftables JSON contains no chain.")
    _validate_chain_structure(ruleset)

    positions = {}
    for body in pending_rules:
        rule = _parse_rule(ruleset, body, positions)
        if rule is None:
            continue
        chain = ruleset.chains.get(rule.chain)
        if chain is None:
            raise InputError("Rule refers to missing chain %s." % rule.chain)
        chain.rules.append(rule)

    _mark_stage_unsupported(ruleset)
    return ruleset


def parse_flows(data):
    if not isinstance(data, dict):
        raise InputError("expected_flows.json has an unexpected structure.")
    try:
        return _parse_flows_body(data)
    except InputError:
        raise
    except RecursionError as exc:
        raise InputError("expected_flows.json is nested too deeply.") from exc
    except (TypeError, KeyError, AttributeError, ValueError) as exc:
        raise InputError("expected_flows.json has an unexpected nested structure.") from exc


def _parse_flows_body(data):
    topology = data.get("topology")
    flows = data.get("flows")
    if not isinstance(topology, dict):
        raise InputError("expected_flows.json is missing topology.")
    if not isinstance(flows, list):
        raise InputError("expected_flows.json is missing a flow list.")
    if not flows:
        raise InputError("expected_flows.json contains an empty flow list.")
    _validate_topology(topology)

    seen = set()
    for index, flow in enumerate(flows):
        if not isinstance(flow, dict):
            raise InputError("Flow record %s is not an object." % index)
        flow_id = flow.get("id")
        if not isinstance(flow_id, str) or not flow_id:
            raise InputError("Flow record %s is missing an id." % index)
        if flow_id in seen:
            raise InputError("Duplicate flow id %s." % flow_id)
        if flow_id.endswith(" reply"):
            raise InputError("Flow id %s is ambiguous because it ends with ' reply'." % flow_id)
        seen.add(flow_id)
        _validate_flow(flow, topology)
        _validate_nested_flow_values(flow)
    return data


def _mark_incomplete(ruleset, reason):
    if reason not in ruleset.incomplete_reasons:
        ruleset.incomplete_reasons.append(reason)
    ruleset.globally_unsupported = True


def _add_chain(ruleset, body):
    if not isinstance(body, dict) or "name" not in body:
        raise InputError("nftables chain object is malformed.")
    name = body["name"]
    if not isinstance(name, str) or not name:
        raise InputError("nftables chain object is malformed.")
    if name in ruleset.chains:
        raise InputError("Duplicate chain %s." % name)
    hook = body.get("hook")
    prio = body.get("prio", 0)
    policy = body.get("policy")
    chain_type = body.get("type")
    family = body.get("family")
    table = body.get("table")
    if family != "inet" or table != "aegis":
        _mark_incomplete(ruleset, "chain %s is not in table inet aegis" % name)
    if chain_type != "filter":
        _mark_incomplete(ruleset, "unsupported chain type on %s" % name)
    if hook is not None and hook not in ALLOWED_HOOKS:
        _mark_incomplete(ruleset, "unexpected hook %s on %s" % (hook, name))
    if hook and policy not in ("accept", "drop"):
        _mark_incomplete(ruleset, "unsupported chain policy on %s" % name)
    if not isinstance(prio, int):
        _mark_incomplete(ruleset, "invalid priority on %s" % name)
        prio = 0
    extra = set(body) - {"family", "table", "name", "handle", "type", "hook", "prio", "policy"}
    if extra:
        _mark_incomplete(ruleset, "unsupported chain fields on %s" % name)
    ruleset.chains[name] = Chain(
        name=name,
        hook=hook,
        prio=prio,
        policy=policy,
        chain_type=chain_type,
        family=family,
        table=table,
    )


def _validate_chain_structure(ruleset):
    hooks = {}
    for name, expected in REQUIRED_CHAINS.items():
        chain = ruleset.chains.get(name)
        if chain is None:
            raise InputError("nftables JSON is missing the %s chain." % name)
        if chain.hook != expected["hook"]:
            _mark_incomplete(ruleset, "chain %s has unexpected hook" % name)
        if chain.prio != expected["prio"]:
            _mark_incomplete(ruleset, "chain %s has unexpected priority" % name)
        if chain.chain_type != expected["type"]:
            _mark_incomplete(ruleset, "unsupported chain type on %s" % name)
    for name, chain in ruleset.chains.items():
        if name not in REQUIRED_CHAINS:
            _mark_incomplete(ruleset, "unexpected additional chain %s" % name)
        if chain.hook:
            hooks.setdefault(chain.hook, []).append(name)
    for hook, names in hooks.items():
        if len(names) > 1:
            _mark_incomplete(ruleset, "duplicate hook %s" % hook)
    for required in ("prerouting", "input", "forward", "output"):
        if ruleset.chain_by_hook(required) is None:
            raise InputError("nftables JSON is missing the %s chain." % required)


def _parse_rule(ruleset, body, positions):
    if not isinstance(body, dict):
        _mark_incomplete(ruleset, "malformed rule")
        return None
    chain_name = body.get("chain")
    if not chain_name:
        raise InputError("Rule is missing a chain name.")
    if body.get("family") != "inet" or body.get("table") != "aegis":
        _mark_incomplete(ruleset, "rule in chain %s is not in table inet aegis" % chain_name)
    extra = set(body) - {"family", "table", "chain", "handle", "comment", "expr", "index"}
    if extra:
        _mark_incomplete(ruleset, "unsupported rule fields in chain %s" % chain_name)
    positions[chain_name] = positions.get(chain_name, 0) + 1
    comment = body.get("comment")
    if comment is not None and not _comment_ok(comment):
        raise InputError("Rule in chain %s has a malformed comment." % chain_name)
    conditions = []
    verdicts = []
    unsupported = False
    exprs = body.get("expr")
    if not isinstance(exprs, list):
        raise InputError("Rule in chain %s has no expression list." % chain_name)

    for expr in exprs:
        if not isinstance(expr, dict) or len(expr) != 1:
            unsupported = True
            conditions.append(Condition("unsupported", unsupported=True, detail="malformed expression"))
            _mark_incomplete(ruleset, "malformed expression in chain %s" % chain_name)
            continue
        key = next(iter(expr))
        value = expr[key]
        if key == "comment" and not comment:
            if not _comment_ok(value):
                raise InputError("Rule in chain %s has a malformed comment." % chain_name)
            comment = value
            continue
        if key == "counter":
            if value is not None and not isinstance(value, dict):
                unsupported = True
                _mark_incomplete(ruleset, "unsupported counter in chain %s" % chain_name)
            continue
        if key in ("accept", "drop"):
            verdicts.append(key)
            continue
        if key in INCOMPLETE_EXPR_KEYS:
            _mark_incomplete(ruleset, "jump")
            unsupported = True
            verdicts.append(key)
            continue
        if key != "match":
            unsupported = True
            conditions.append(Condition("unsupported", unsupported=True, detail=key))
            _mark_incomplete(ruleset, "unsupported expression %s in chain %s" % (key, chain_name))
            continue
        condition = _parse_match(value)
        conditions.append(condition)
        if condition.unsupported:
            unsupported = True
            _mark_incomplete(
                ruleset,
                "unsupported match in chain %s: %s" % (chain_name, condition.detail or "unsupported"),
            )

    if len(verdicts) != 1 or verdicts[0] not in ("accept", "drop"):
        unsupported = True
        _mark_incomplete(ruleset, "unsupported or multiple verdicts in chain %s" % chain_name)
        verdict = verdicts[0] if verdicts else None
    else:
        verdict = verdicts[0]

    return Rule(
        chain=chain_name,
        comment=comment,
        position=positions[chain_name],
        conditions=conditions,
        verdict=verdict,
        unsupported=unsupported,
    )


def _parse_match(body):
    if not isinstance(body, dict):
        return Condition("unsupported", unsupported=True, detail="malformed match")
    op = body.get("op")
    left = body.get("left")
    right = body.get("right")
    extra = set(body) - {"op", "left", "right"}
    if extra:
        return Condition("unsupported", unsupported=True, detail="unsupported match fields")
    if op not in ("==", "!=", "in"):
        return Condition("unsupported", unsupported=True, detail="unsupported operator")

    kind = None
    if isinstance(left, dict) and "meta" in left:
        if set(left) != {"meta"} or not isinstance(left["meta"], dict) or set(left["meta"]) != {"key"}:
            return Condition("unsupported", unsupported=True, detail="unsupported meta match")
        key = left["meta"].get("key")
        if key in ("iifname", "oifname", "nfproto"):
            kind = key
        else:
            return Condition("unsupported", unsupported=True, detail="unsupported meta key")
    elif isinstance(left, dict) and "payload" in left:
        payload = left["payload"]
        if set(left) != {"payload"} or not isinstance(payload, dict):
            return Condition("unsupported", unsupported=True, detail="malformed payload")
        if set(payload) != {"protocol", "field"}:
            return Condition("unsupported", unsupported=True, detail="unsupported payload keys")
        mapping = {
            ("ip", "saddr"): "ip_saddr",
            ("ip", "daddr"): "ip_daddr",
            ("icmp", "type"): "icmp_type",
            ("tcp", "dport"): "tcp_dport",
            ("tcp", "sport"): "tcp_sport",
            ("udp", "dport"): "udp_dport",
            ("udp", "sport"): "udp_sport",
        }
        kind = mapping.get((payload.get("protocol"), payload.get("field")))
        if not kind:
            return Condition("unsupported", unsupported=True, detail="unsupported payload")
    elif isinstance(left, dict) and "ct" in left:
        if set(left) != {"ct"} or not isinstance(left["ct"], dict) or set(left["ct"]) != {"key"}:
            return Condition("unsupported", unsupported=True, detail="unsupported ct match")
        if left["ct"].get("key") == "state":
            kind = "ct_state"
        else:
            return Condition("unsupported", unsupported=True, detail="unsupported ct key")
    elif isinstance(left, dict) and "&" in left:
        if set(left) != {"&"}:
            return Condition("unsupported", unsupported=True, detail="unsupported flags")
        parsed = _parse_flag_mask(left["&"], right)
        if parsed is None:
            return Condition("unsupported", unsupported=True, detail="unsupported flags")
        return Condition("tcp_flags", op, parsed)
    else:
        return Condition("unsupported", unsupported=True, detail="unsupported match")

    problem = _right_hand_problem(kind, op, right)
    if problem:
        return Condition(kind, op, right, unsupported=True, detail=problem)
    return Condition(kind, op, right)


def _parse_flag_mask(body, right):
    if not isinstance(body, list) or len(body) != 2:
        return None
    payload = body[0]
    mask = body[1]
    inner = payload.get("payload") if isinstance(payload, dict) else None
    if not isinstance(payload, dict) or set(payload) != {"payload"} or not isinstance(inner, dict):
        return None
    if set(inner) != {"protocol", "field"}:
        return None
    if inner.get("protocol") != "tcp" or inner.get("field") != "flags":
        return None
    if not _flag_names_ok(mask) or not _flag_names_ok(right):
        return None
    return (mask, right)


def _flag_names_ok(value):
    names = [value] if isinstance(value, str) else value
    if not isinstance(names, list) or not names:
        return False
    return all(isinstance(name, str) and name in TCP_FLAGS for name in names)


def _right_hand_problem(kind, op, right):
    if kind == "ct_state" and isinstance(right, list) and op in ("==", "!="):
        return "ambiguous ct state list"
    if isinstance(right, str) and right.startswith("@"):
        return "named-set reference"
    if isinstance(right, dict):
        keys = set(right)
        if keys == {"set"}:
            return _sequence_problem(kind, right["set"], allow_range=False)
        if keys == {"range"}:
            return _range_problem(kind, right["range"])
        if keys == {"prefix"}:
            if kind not in ("ip_saddr", "ip_daddr"):
                return "unsupported prefix"
            return _prefix_problem(right["prefix"])
        return "unsupported match value"
    if isinstance(right, list):
        return _sequence_problem(kind, right, allow_range=True)
    return _scalar_problem(kind, right)


def _sequence_problem(kind, values, allow_range):
    if not isinstance(values, list) or not values:
        return "malformed set"
    for item in values:
        if isinstance(item, str) and item.startswith("@"):
            return "named-set reference"
        if isinstance(item, str) and "*" in item and kind in ("iifname", "oifname"):
            return "interface wildcard"
        if isinstance(item, dict):
            if set(item) == {"range"} and allow_range:
                problem = _range_problem(kind, item["range"])
            elif set(item) == {"prefix"}:
                problem = _prefix_problem(item["prefix"]) if kind in ("ip_saddr", "ip_daddr") else "unsupported prefix"
            else:
                problem = "unsupported match value"
            if problem:
                return problem
            continue
        problem = _scalar_problem(kind, item)
        if problem:
            return problem
    return None


def _range_problem(kind, bounds):
    if not isinstance(bounds, list) or len(bounds) != 2:
        return "malformed range"
    start, end = bounds
    if kind in ("tcp_dport", "tcp_sport", "udp_dport", "udp_sport"):
        if not _port_ok(start) or not _port_ok(end) or start > end:
            return "malformed range"
        return None
    if kind in ("ip_saddr", "ip_daddr"):
        if not _ipv4_ok(start) or not _ipv4_ok(end):
            return "malformed range"
        return None
    return "unsupported range"


def _prefix_problem(prefix):
    if not isinstance(prefix, dict) or set(prefix) != {"addr", "len"}:
        return "malformed prefix"
    if not _ipv4_ok(prefix.get("addr")):
        return "malformed prefix"
    length = prefix.get("len")
    if not isinstance(length, int) or length < 0 or length > 32:
        return "malformed prefix"
    return None


def _scalar_problem(kind, value):
    if kind in ("iifname", "oifname"):
        if not isinstance(value, str) or not value:
            return "unsupported interface value"
        if "*" in value:
            return "interface wildcard"
        return None
    if kind == "nfproto":
        if value not in ("ipv4", "ipv6"):
            return "unsupported nfproto value"
        return None
    if kind in ("ip_saddr", "ip_daddr"):
        if not _ipv4_ok(value):
            return "unsupported address value"
        return None
    if kind == "icmp_type":
        if value not in ICMP_TYPES:
            return "unsupported icmp type"
        return None
    if kind in ("tcp_dport", "tcp_sport", "udp_dport", "udp_sport"):
        if not _port_ok(value):
            return "unsupported port value"
        return None
    if kind == "ct_state":
        if value not in CT_STATES:
            return "unsupported ct state"
        return None
    return "unsupported match value"


def _port_ok(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535


def _ipv4_ok(value):
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError):
        return False
    return True


def _validate_topology(topology):
    for zone in ENDPOINT_ZONES:
        info = topology.get(zone)
        if not isinstance(info, dict):
            raise InputError("Topology is missing zone %s." % zone)
        for field in ("namespace", "interface", "address", "gateway", "firewall_interface"):
            if not isinstance(info.get(field), str) or not info.get(field):
                raise InputError("Topology zone %s has an invalid %s." % (zone, field))
        if not _ipv4_ok(info["address"]) or not _ipv4_ok(info["gateway"]):
            raise InputError("Topology zone %s has an invalid address." % zone)
    firewall = topology.get("firewall")
    if not isinstance(firewall, dict) or not isinstance(firewall.get("namespace"), str):
        raise InputError("Topology is missing the firewall zone.")


def _validate_flow(flow, topology):
    kind = flow.get("kind")
    expected = flow.get("expected")
    if kind in RUNTIME_ONLY_KINDS:
        if kind == "snapshot" and expected != "identical":
            raise InputError("Flow %s has an invalid expected value." % flow["id"])
        if kind == "ipv6-forward" and expected != "disabled":
            raise InputError("Flow %s has an invalid expected value." % flow["id"])
        return
    if kind not in EVALUATED_KINDS:
        raise InputError("Flow %s has an unsupported kind." % flow["id"])
    if expected not in ("allow", "deny"):
        raise InputError("Flow %s has an invalid expected verdict." % flow["id"])
    counter = flow.get("counter")
    if not isinstance(counter, dict) or not isinstance(counter.get("chain"), str) or not isinstance(counter.get("comment"), str):
        raise InputError("Flow %s is missing a required counter." % flow["id"])
    if "established_counter" in flow:
        established = flow["established_counter"]
        if not isinstance(established, dict) or not isinstance(established.get("chain"), str) or not isinstance(established.get("comment"), str):
            raise InputError("Flow %s has a malformed established counter." % flow["id"])

    source = flow.get("source")
    destination = flow.get("destination")
    if not isinstance(source, dict) or not isinstance(destination, dict):
        raise InputError("Flow %s is missing source or destination." % flow["id"])
    _validate_endpoint(flow["id"], source, topology, "source")
    _validate_endpoint(flow["id"], destination, topology, "destination")

    interfaces = flow.get("firewall_interfaces")
    if interfaces is not None:
        if not isinstance(interfaces, dict) or not isinstance(interfaces.get("in"), str):
            raise InputError("Flow %s has malformed firewall interfaces." % flow["id"])
        source_zone = topology.get(source.get("zone")) or {}
        if source.get("zone") in ENDPOINT_ZONES and interfaces.get("in") != source_zone.get("firewall_interface"):
            raise InputError("Flow %s has an inconsistent inbound interface." % flow["id"])
        dest_zone = destination.get("zone")
        if dest_zone in ENDPOINT_ZONES:
            if interfaces.get("out") != topology[dest_zone]["firewall_interface"]:
                raise InputError("Flow %s has an inconsistent outbound interface." % flow["id"])

    if kind == "spoof":
        if not _ipv4_ok(flow.get("spoof_address")):
            raise InputError("Flow %s is missing a valid spoof_address." % flow["id"])
    if kind in ("tcp", "udp"):
        port = flow.get("port", destination.get("port"))
        if not _port_ok(port):
            raise InputError("Flow %s has an invalid port." % flow["id"])
        if "port" in flow and "port" in destination and flow.get("port") != destination.get("port"):
            raise InputError("Flow %s has conflicting port values." % flow["id"])
        if flow.get("protocol") != kind:
            raise InputError("Flow %s has an inconsistent protocol." % flow["id"])
    if "source_port" in flow and not _port_ok(flow.get("source_port")):
        raise InputError("Flow %s has an invalid source_port." % flow["id"])
    if kind == "ipv6-input" and destination.get("zone") != "firewall":
        raise InputError("Flow %s has an inconsistent IPv6 destination." % flow["id"])


def _validate_endpoint(flow_id, endpoint, topology, role):
    zone = endpoint.get("zone")
    if zone not in ENDPOINT_ZONES and zone != "firewall":
        raise InputError("Flow %s has an invalid %s zone." % (flow_id, role))
    if zone in ENDPOINT_ZONES:
        info = topology[zone]
        if "address" in endpoint and endpoint.get("address") != info["address"]:
            raise InputError("Flow %s has an inconsistent %s address." % (flow_id, role))
        if "namespace" in endpoint and endpoint.get("namespace") != info["namespace"]:
            raise InputError("Flow %s has an inconsistent %s namespace." % (flow_id, role))
        if "interface" in endpoint and endpoint.get("interface") not in (info["interface"], info["firewall_interface"]):
            raise InputError("Flow %s has an inconsistent %s interface." % (flow_id, role))
    if zone == "firewall" and "address" in endpoint and not _ipv4_ok(endpoint.get("address")):
        raise InputError("Flow %s has an invalid firewall address." % flow_id)
    if "port" in endpoint and not _port_ok(endpoint.get("port")):
        raise InputError("Flow %s has an invalid %s port." % (flow_id, role))
    for field, value in endpoint.items():
        if isinstance(value, (dict, list)):
            raise InputError("Flow %s has a nested %s %s value." % (flow_id, role, field))


def _validate_nested_flow_values(flow):
    for field, value in flow.items():
        if field in ("source", "destination", "firewall_interfaces", "counter", "established_counter"):
            if value is not None and not isinstance(value, dict):
                raise InputError("Flow %s has a malformed %s value." % (flow["id"], field))
            if isinstance(value, dict):
                for nested_key, nested_value in value.items():
                    if isinstance(nested_value, (dict, list)):
                        raise InputError("Flow %s has a nested %s.%s value." % (flow["id"], field, nested_key))
            continue
        if isinstance(value, (dict, list)):
            raise InputError("Flow %s has a nested %s value." % (flow["id"], field))


def _comment_ok(value):
    if not isinstance(value, str) or not value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _mark_stage_unsupported(ruleset):
    for chain in ruleset.chains.values():
        for rule in chain.rules:
            if chain.hook == "prerouting" and any(condition.kind == "oifname" for condition in rule.conditions):
                rule.unsupported = True
                _mark_incomplete(
                    ruleset,
                    "prerouting output-interface match on %s" % rule.label(),
                )
            if (
                chain.prio is not None
                and chain.prio <= CONNTRACK_PRIO
                and any(condition.kind == "ct_state" for condition in rule.conditions)
            ):
                rule.unsupported = True
                _mark_incomplete(
                    ruleset,
                    "connection-state match before connection tracking on %s" % rule.label(),
                )
