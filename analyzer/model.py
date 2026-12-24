"""Shared nftables rule model and three-valued matching.

checks.py and evaluator.py must use this module. They must not interpret
nftables JSON on their own. covers() decides whether one rule provably
matches every packet that another rule matches.
"""

import ipaddress


TRUE = True
FALSE = False
UNKNOWN = None

TCP_FLAG_BITS = {
    "fin": 0x01,
    "syn": 0x02,
    "rst": 0x04,
    "ack": 0x10,
}
ICMP_OTHER = "other"
CONNTRACK_PRIO = -200


def tcp_flag_combinations():
    """All combinations of the supported TCP flag bits, using their real values."""
    combinations = {0}
    for bit in TCP_FLAG_BITS.values():
        combinations |= {value | bit for value in combinations}
    return frozenset(combinations)


TCP_FLAG_COMBINATIONS = tcp_flag_combinations()


class Packet:
    """One packet presented to the static evaluator."""

    def __init__(
        self,
        nfproto,
        iifname,
        oifname=None,
        saddr=None,
        daddr=None,
        protocol=None,
        sport=UNKNOWN,
        dport=None,
        icmp_type=None,
        ct_state=None,
        tcp_flags=None,
        oif_known=True,
    ):
        self.nfproto = nfproto
        self.iifname = iifname
        self.oifname = oifname
        self.saddr = saddr
        self.daddr = daddr
        self.protocol = protocol
        self.sport = sport
        self.dport = dport
        self.icmp_type = icmp_type
        self.ct_state = ct_state
        self.tcp_flags = set(tcp_flags or [])
        self.oif_known = oif_known


class Condition:
    """One match condition. evaluate() returns TRUE, FALSE, or UNKNOWN."""

    def __init__(self, kind, op="==", value=None, unsupported=False, detail=""):
        self.kind = kind
        self.op = op
        self.value = value
        self.unsupported = unsupported
        self.detail = detail

    def evaluate(self, packet, chain_prio):
        if self.unsupported:
            return UNKNOWN
        if self.kind == "ct_state" and chain_prio is not None and chain_prio <= CONNTRACK_PRIO:
            return UNKNOWN
        if self.kind == "iifname":
            return _compare_exact(packet.iifname, self.op, self.value)
        if self.kind == "oifname":
            if not packet.oif_known:
                return UNKNOWN
            return _compare_exact(packet.oifname, self.op, self.value)
        if self.kind == "nfproto":
            return _compare_exact(packet.nfproto, self.op, self.value)
        if self.kind == "ip_saddr":
            return _match_ip(packet, packet.saddr, self.op, self.value)
        if self.kind == "ip_daddr":
            return _match_ip(packet, packet.daddr, self.op, self.value)
        if self.kind == "icmp_type":
            if packet.nfproto != "ipv4":
                return FALSE
            actual = packet.icmp_type
            if actual is not None and actual not in _DISCRETE_UNIVERSE["icmp_type"]:
                actual = ICMP_OTHER
            return _match_protocol_field(packet, "icmp", actual, self.op, self.value)
        if self.kind == "tcp_dport":
            return _match_protocol_field(packet, "tcp", packet.dport, self.op, self.value)
        if self.kind == "tcp_sport":
            return _match_protocol_field(packet, "tcp", packet.sport, self.op, self.value)
        if self.kind == "udp_dport":
            return _match_protocol_field(packet, "udp", packet.dport, self.op, self.value)
        if self.kind == "udp_sport":
            return _match_protocol_field(packet, "udp", packet.sport, self.op, self.value)
        if self.kind == "tcp_flags":
            return _match_tcp_flags(packet, self.op, self.value)
        if self.kind == "ct_state":
            return _match_ct_state(packet.ct_state, self.op, self.value)
        return UNKNOWN


class Rule:
    """One parsed rule. Comments name the rule; they do not define its meaning."""

    def __init__(self, chain, comment, position, conditions, verdict, unsupported=False):
        self.chain = chain
        self.comment = comment
        self.position = position
        self.conditions = conditions
        self.verdict = verdict
        self.unsupported = unsupported

    def label(self):
        comment = self.comment if self.comment else "(no comment)"
        return "%s rule %s %s" % (self.chain, self.position, comment)

    def matches(self, packet, chain_prio):
        saw_unknown = self.unsupported or self.verdict not in ("accept", "drop")
        for condition in self.conditions:
            result = condition.evaluate(packet, chain_prio)
            if result is FALSE:
                return FALSE
            if result is UNKNOWN:
                saw_unknown = True
        if saw_unknown:
            return UNKNOWN
        return TRUE


class Chain:
    def __init__(self, name, hook, prio, policy, chain_type="filter", family=None, table=None):
        self.name = name
        self.hook = hook
        self.prio = prio
        self.policy = policy
        self.chain_type = chain_type
        self.family = family
        self.table = table
        self.rules = []


class Ruleset:
    def __init__(self):
        self.table_family = None
        self.table_name = None
        self.chains = {}
        self.incomplete_reasons = []
        self.globally_unsupported = False

    def chain_by_hook(self, hook):
        found = [chain for chain in self.chains.values() if chain.hook == hook]
        if len(found) != 1:
            return None
        return found[0]


def _compare_exact(actual, op, expected):
    if actual is UNKNOWN or actual is None:
        return UNKNOWN
    if isinstance(expected, str) and "*" in expected:
        return UNKNOWN
    matched = _value_matches(actual, expected)
    if matched is UNKNOWN:
        return UNKNOWN
    if op == "==":
        return TRUE if matched else FALSE
    if op == "!=":
        return FALSE if matched else TRUE
    if op == "in":
        return TRUE if matched else FALSE
    return UNKNOWN


def _match_ip(packet, actual, op, expected):
    if packet.nfproto != "ipv4":
        return FALSE
    if actual is UNKNOWN or actual is None:
        return UNKNOWN
    return _compare_ip_value(actual, op, expected)


def _match_protocol_field(packet, protocol, actual, op, expected):
    if packet.protocol != protocol:
        if packet.protocol is None:
            return UNKNOWN
        return FALSE
    if actual is UNKNOWN or actual is None:
        return UNKNOWN
    matched = _value_matches(actual, expected)
    if matched is UNKNOWN:
        return UNKNOWN
    if op == "==":
        return TRUE if matched else FALSE
    if op == "!=":
        return FALSE if matched else TRUE
    if op == "in":
        return TRUE if matched else FALSE
    return UNKNOWN


def _match_tcp_flags(packet, op, expected):
    if packet.protocol != "tcp":
        if packet.protocol is None:
            return UNKNOWN
        return FALSE
    mask_names, expected_flags = expected
    mask = _flag_mask(mask_names)
    want = _flag_mask(expected_flags)
    if mask is None or want is None:
        return UNKNOWN
    have = _flag_mask(packet.tcp_flags)
    if have is None:
        return UNKNOWN
    matched = (have & mask) == want
    if op == "==":
        return TRUE if matched else FALSE
    if op == "!=":
        return FALSE if matched else TRUE
    return UNKNOWN


def _match_ct_state(actual, op, expected):
    if actual is UNKNOWN or actual is None:
        return UNKNOWN
    matched = _value_matches(actual, expected)
    if matched is UNKNOWN:
        return UNKNOWN
    if op in ("==", "in"):
        return TRUE if matched else FALSE
    if op == "!=":
        return FALSE if matched else TRUE
    return UNKNOWN


def _compare_ip_value(actual, op, expected):
    try:
        actual_ip = ipaddress.IPv4Address(actual)
    except (ipaddress.AddressValueError, ValueError):
        return UNKNOWN
    matched = _ip_matches(actual_ip, expected)
    if matched is UNKNOWN:
        return UNKNOWN
    if op == "==":
        return TRUE if matched else FALSE
    if op == "!=":
        return FALSE if matched else TRUE
    if op == "in":
        return TRUE if matched else FALSE
    return UNKNOWN


def _ip_matches(actual_ip, expected):
    if isinstance(expected, dict) and "prefix" in expected:
        prefix = expected["prefix"]
        try:
            network = ipaddress.IPv4Network("%s/%s" % (prefix["addr"], prefix["len"]), strict=False)
        except (KeyError, ValueError, ipaddress.AddressValueError, ipaddress.NetmaskValueError):
            return UNKNOWN
        return actual_ip in network
    if isinstance(expected, dict) and "set" in expected:
        return _any_match(actual_ip, expected["set"], _ip_matches)
    if isinstance(expected, dict) and "range" in expected:
        bounds = expected["range"]
        if not isinstance(bounds, list) or len(bounds) != 2:
            return UNKNOWN
        try:
            start = ipaddress.IPv4Address(bounds[0])
            end = ipaddress.IPv4Address(bounds[1])
        except (ipaddress.AddressValueError, ValueError):
            return UNKNOWN
        return start <= actual_ip <= end
    if isinstance(expected, list):
        return _any_match(actual_ip, expected, _ip_matches)
    try:
        return actual_ip == ipaddress.IPv4Address(expected)
    except (ipaddress.AddressValueError, ValueError, TypeError):
        return UNKNOWN


def _value_matches(actual, expected):
    if isinstance(expected, dict) and "set" in expected:
        return _any_match(actual, expected["set"], _value_matches)
    if isinstance(expected, dict) and "range" in expected:
        bounds = expected["range"]
        if not isinstance(bounds, list) or len(bounds) != 2:
            return UNKNOWN
        try:
            return bounds[0] <= actual <= bounds[1]
        except TypeError:
            return UNKNOWN
    if isinstance(expected, dict) and "prefix" in expected:
        try:
            return _ip_matches(ipaddress.IPv4Address(actual), expected)
        except (ipaddress.AddressValueError, ValueError, TypeError):
            return UNKNOWN
    if isinstance(expected, list):
        return _any_match(actual, expected, _value_matches)
    if isinstance(expected, (dict, list)):
        return UNKNOWN
    if isinstance(expected, str) and expected.startswith("@"):
        return UNKNOWN
    return actual == expected


def _any_match(actual, values, matcher):
    saw_unknown = False
    if not isinstance(values, list):
        return UNKNOWN
    for item in values:
        matched = matcher(actual, item)
        if matched is TRUE or matched is True:
            return TRUE
        if matched is UNKNOWN or matched is None:
            saw_unknown = True
    if saw_unknown:
        return UNKNOWN
    return FALSE


def _flag_mask(names):
    if isinstance(names, str):
        names = [names]
    if not isinstance(names, (list, set, tuple)):
        return None
    mask = 0
    for name in names:
        if name not in TCP_FLAG_BITS:
            return None
        mask |= TCP_FLAG_BITS[name]
    return mask


def covers(earlier, later, chain_prio=None):
    """Return TRUE if earlier provably matches every packet that later matches.

    FALSE means a packet exists that later matches and earlier does not.
    UNKNOWN means coverage cannot be proven. Unsupported rules, unresolved
    conditions, and forms this bounded checker does not model return UNKNOWN.
    Verdicts are ignored; coverage is about matching packet space only.
    """
    if earlier is None or later is None:
        return UNKNOWN
    if earlier.unsupported or later.unsupported:
        return UNKNOWN
    if earlier.verdict not in ("accept", "drop") or later.verdict not in ("accept", "drop"):
        return UNKNOWN
    earlier_space = _rule_space(earlier, chain_prio)
    later_space = _rule_space(later, chain_prio)
    if earlier_space is UNKNOWN or later_space is UNKNOWN:
        return UNKNOWN
    if later_space.get("empty"):
        return TRUE
    if earlier_space.get("empty"):
        return FALSE
    return _space_covers(earlier_space, later_space)


def _rule_space(rule, chain_prio):
    space = {
        "empty": False,
        "nfproto": None,
        "iifname": None,
        "oifname": None,
        "protocol": None,
        "saddr": None,
        "daddr": None,
        "sport": None,
        "dport": None,
        "icmp_type": None,
        "ct_state": None,
        "tcp_flags": None,
    }
    for condition in rule.conditions:
        if condition.unsupported:
            return UNKNOWN
        applied = _apply_condition(space, condition, chain_prio)
        if applied is UNKNOWN:
            return UNKNOWN
        if space["empty"]:
            return space
    _apply_implicits(space)
    return space


def _apply_condition(space, condition, chain_prio):
    kind = condition.kind
    op = condition.op
    value = condition.value
    if kind == "ct_state" and chain_prio is not None and chain_prio <= CONNTRACK_PRIO:
        return UNKNOWN
    if kind == "iifname":
        return _restrict_discrete(space, "iifname", op, value)
    if kind == "oifname":
        return _restrict_discrete(space, "oifname", op, value)
    if kind == "nfproto":
        return _restrict_discrete(space, "nfproto", op, value)
    if kind == "ip_saddr":
        _require_ipv4(space)
        return _restrict_ip(space, "saddr", op, value)
    if kind == "ip_daddr":
        _require_ipv4(space)
        return _restrict_ip(space, "daddr", op, value)
    if kind == "icmp_type":
        _require_ipv4(space)
        _require_protocol(space, "icmp")
        return _restrict_discrete(space, "icmp_type", op, value)
    if kind == "tcp_dport":
        _require_protocol(space, "tcp")
        return _restrict_ports(space, "dport", op, value)
    if kind == "tcp_sport":
        _require_protocol(space, "tcp")
        return _restrict_ports(space, "sport", op, value)
    if kind == "udp_dport":
        _require_protocol(space, "udp")
        return _restrict_ports(space, "dport", op, value)
    if kind == "udp_sport":
        _require_protocol(space, "udp")
        return _restrict_ports(space, "sport", op, value)
    if kind == "tcp_flags":
        _require_protocol(space, "tcp")
        return _restrict_flags(space, op, value)
    if kind == "ct_state":
        return _restrict_discrete(space, "ct_state", op, value)
    return UNKNOWN


def _apply_implicits(space):
    if space["saddr"] is not None or space["daddr"] is not None or space["icmp_type"] is not None:
        _require_ipv4(space)
    if space["tcp_flags"] is not None:
        _require_protocol(space, "tcp")
    if space["icmp_type"] is not None:
        _require_protocol(space, "icmp")
    if space["sport"] is not None or space["dport"] is not None:
        protocol = space["protocol"]
        if protocol is not None and protocol.isdisjoint({"tcp", "udp"}):
            space["empty"] = True


def _require_ipv4(space):
    _intersect_discrete(space, "nfproto", {"ipv4"})


def _require_protocol(space, protocol):
    _intersect_discrete(space, "protocol", {protocol})


def _intersect_discrete(space, field, allowed):
    current = space[field]
    allowed = set(allowed)
    if current is None:
        space[field] = allowed
        return
    space[field] = current & allowed
    if not space[field]:
        space["empty"] = True


def _restrict_discrete(space, field, op, value):
    parsed = _discrete_values(value)
    if parsed is UNKNOWN:
        return UNKNOWN
    if op in ("==", "in"):
        _intersect_discrete(space, field, parsed)
        return TRUE
    if op == "!=":
        current = space[field]
        if current is None:
            universe = _DISCRETE_UNIVERSE[field]
            if universe is None:
                return UNKNOWN
            space[field] = universe - parsed
        else:
            space[field] = current - parsed
        if space[field] is not None and not space[field]:
            space["empty"] = True
        return TRUE
    return UNKNOWN


_DISCRETE_UNIVERSE = {
    "nfproto": {"ipv4", "ipv6"},
    "protocol": {"tcp", "udp", "icmp"},
    "ct_state": {"new", "established", "related", "invalid", "untracked"},
    "icmp_type": {
        "echo-reply",
        "destination-unreachable",
        "echo-request",
        "time-exceeded",
        ICMP_OTHER,
    },
    "iifname": None,
    "oifname": None,
}


def _discrete_values(value):
    if isinstance(value, dict) and "set" in value:
        return _discrete_values(value["set"])
    if isinstance(value, list):
        found = set()
        for item in value:
            parsed = _discrete_values(item)
            if parsed is UNKNOWN:
                return UNKNOWN
            found.update(parsed)
        return found
    if isinstance(value, dict):
        return UNKNOWN
    if isinstance(value, str) and (value.startswith("@") or "*" in value):
        return UNKNOWN
    if isinstance(value, (str, int)):
        return {value}
    return UNKNOWN


def _restrict_ip(space, field, op, value):
    parsed = _ip_networks(value)
    if parsed is UNKNOWN:
        return UNKNOWN
    current = space[field]
    if op in ("==", "in"):
        incoming = {"mode": "pos", "networks": parsed}
    elif op == "!=":
        incoming = {"mode": "neg", "networks": parsed}
    else:
        return UNKNOWN
    space[field] = _intersect_ip(current, incoming)
    if space[field] is UNKNOWN:
        return UNKNOWN
    if space[field].get("empty"):
        space["empty"] = True
    return TRUE


def _ip_networks(value):
    if isinstance(value, dict) and "set" in value:
        return _ip_networks(value["set"])
    if isinstance(value, list):
        networks = []
        for item in value:
            parsed = _ip_networks(item)
            if parsed is UNKNOWN:
                return UNKNOWN
            networks.extend(parsed)
        return networks
    if isinstance(value, dict) and "prefix" in value:
        prefix = value["prefix"]
        try:
            network = ipaddress.IPv4Network("%s/%s" % (prefix["addr"], prefix["len"]), strict=False)
        except (KeyError, TypeError, ValueError, ipaddress.AddressValueError, ipaddress.NetmaskValueError):
            return UNKNOWN
        return [network]
    if isinstance(value, dict) and "range" in value:
        bounds = value["range"]
        if not isinstance(bounds, list) or len(bounds) != 2:
            return UNKNOWN
        try:
            start = ipaddress.IPv4Address(bounds[0])
            end = ipaddress.IPv4Address(bounds[1])
        except (ipaddress.AddressValueError, ValueError, TypeError):
            return UNKNOWN
        if start > end:
            return UNKNOWN
        return list(ipaddress.summarize_address_range(start, end))
    try:
        return [ipaddress.IPv4Network("%s/32" % value)]
    except (ipaddress.AddressValueError, ValueError, TypeError):
        return UNKNOWN


def _intersect_ip(current, incoming):
    if current is None:
        return incoming
    if current.get("empty") or incoming.get("empty"):
        return {"mode": "pos", "networks": [], "empty": True}
    if current["mode"] == "pos" and incoming["mode"] == "pos":
        networks = _intersect_network_lists(current["networks"], incoming["networks"])
        return {"mode": "pos", "networks": networks, "empty": not networks}
    if current["mode"] == "neg" and incoming["mode"] == "neg":
        return {"mode": "neg", "networks": current["networks"] + incoming["networks"]}
    positive = current if current["mode"] == "pos" else incoming
    negative = incoming if current["mode"] == "pos" else current
    kept = []
    for network in positive["networks"]:
        remainder = _subtract_networks(network, negative["networks"])
        if remainder is UNKNOWN:
            return UNKNOWN
        kept.extend(remainder)
    return {"mode": "pos", "networks": kept, "empty": not kept}


def _intersect_network_lists(left, right):
    found = []
    for first in left:
        for second in right:
            if first.overlaps(second):
                start = max(first.network_address, second.network_address)
                end = min(first.broadcast_address, second.broadcast_address)
                found.extend(ipaddress.summarize_address_range(start, end))
    return found


def _subtract_networks(network, excluded):
    remaining = [network]
    for block in excluded:
        next_remaining = []
        for item in remaining:
            if not item.overlaps(block):
                next_remaining.append(item)
                continue
            if block.supernet_of(item) or block == item:
                continue
            start = max(item.network_address, block.network_address)
            end = min(item.broadcast_address, block.broadcast_address)
            overlaps = list(ipaddress.summarize_address_range(start, end))
            leftover = [item]
            failed = False
            for piece in overlaps:
                next_leftover = []
                for current in leftover:
                    if not current.overlaps(piece):
                        next_leftover.append(current)
                        continue
                    if piece.supernet_of(current) or piece == current:
                        continue
                    if not piece.subnet_of(current):
                        failed = True
                        break
                    next_leftover.extend(current.address_exclude(piece))
                if failed:
                    break
                leftover = next_leftover
            if failed:
                return UNKNOWN
            next_remaining.extend(leftover)
        remaining = next_remaining
    return remaining


def _restrict_ports(space, field, op, value):
    parsed = _port_ranges(value)
    if parsed is UNKNOWN:
        return UNKNOWN
    current = space[field]
    if op in ("==", "in"):
        incoming = {"mode": "pos", "ranges": parsed}
    elif op == "!=":
        incoming = {"mode": "neg", "ranges": parsed}
    else:
        return UNKNOWN
    space[field] = _intersect_ports(current, incoming)
    if space[field].get("empty"):
        space["empty"] = True
    return TRUE


def _port_ranges(value):
    if isinstance(value, dict) and "set" in value:
        return _port_ranges(value["set"])
    if isinstance(value, list):
        ranges = []
        for item in value:
            parsed = _port_ranges(item)
            if parsed is UNKNOWN:
                return UNKNOWN
            ranges.extend(parsed)
        return ranges
    if isinstance(value, dict) and "range" in value:
        bounds = value["range"]
        if not isinstance(bounds, list) or len(bounds) != 2:
            return UNKNOWN
        start, end = bounds
        if not _port_bound(start) or not _port_bound(end) or start > end:
            return UNKNOWN
        return [(start, end)]
    if _port_bound(value):
        return [(value, value)]
    return UNKNOWN


def _port_bound(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535


def _intersect_ports(current, incoming):
    if current is None:
        return incoming
    if current["mode"] == "pos" and incoming["mode"] == "pos":
        ranges = _intersect_range_lists(current["ranges"], incoming["ranges"])
        return {"mode": "pos", "ranges": ranges, "empty": not ranges}
    if current["mode"] == "neg" and incoming["mode"] == "neg":
        return {"mode": "neg", "ranges": current["ranges"] + incoming["ranges"]}
    positive = current if current["mode"] == "pos" else incoming
    negative = incoming if current["mode"] == "pos" else current
    kept = []
    for start, end in positive["ranges"]:
        kept.extend(_subtract_port_range(start, end, negative["ranges"]))
    return {"mode": "pos", "ranges": kept, "empty": not kept}


def _intersect_range_lists(left, right):
    found = []
    for first_start, first_end in left:
        for second_start, second_end in right:
            start = max(first_start, second_start)
            end = min(first_end, second_end)
            if start <= end:
                found.append((start, end))
    return found


def _subtract_port_range(start, end, excluded):
    remaining = [(start, end)]
    for ex_start, ex_end in excluded:
        next_remaining = []
        for cur_start, cur_end in remaining:
            if ex_end < cur_start or ex_start > cur_end:
                next_remaining.append((cur_start, cur_end))
                continue
            if cur_start < ex_start:
                next_remaining.append((cur_start, ex_start - 1))
            if cur_end > ex_end:
                next_remaining.append((ex_end + 1, cur_end))
        remaining = next_remaining
    return remaining


def _restrict_flags(space, op, value):
    if not isinstance(value, tuple) or len(value) != 2:
        return UNKNOWN
    mask = _flag_mask(value[0])
    want = _flag_mask(value[1])
    if mask is None or want is None:
        return UNKNOWN
    allowed = set()
    for combo in TCP_FLAG_COMBINATIONS:
        matched = (combo & mask) == want
        if op == "==" and matched:
            allowed.add(combo)
        elif op == "!=" and not matched:
            allowed.add(combo)
        elif op not in ("==", "!="):
            return UNKNOWN
    current = space["tcp_flags"]
    space["tcp_flags"] = allowed if current is None else current & allowed
    if not space["tcp_flags"]:
        space["empty"] = True
    return TRUE


def _space_covers(earlier, later):
    discrete_fields = ("nfproto", "iifname", "oifname", "protocol", "icmp_type", "ct_state")
    for field in discrete_fields:
        result = _discrete_covers(earlier[field], later[field], field)
        if result is not TRUE:
            return result
    for field in ("saddr", "daddr"):
        result = _ip_covers(earlier[field], later[field], earlier["nfproto"], later["nfproto"])
        if result is not TRUE:
            return result
    for field in ("sport", "dport"):
        result = _port_covers(earlier[field], later[field], earlier["protocol"], later["protocol"])
        if result is not TRUE:
            return result
    return _flag_covers(earlier["tcp_flags"], later["tcp_flags"], earlier["protocol"], later["protocol"])


def _discrete_covers(earlier, later, field):
    if earlier is None:
        return TRUE
    if later is None:
        universe = _DISCRETE_UNIVERSE.get(field)
        if universe is None:
            return FALSE
        return TRUE if universe <= earlier else FALSE
    return TRUE if later <= earlier else FALSE


def _ip_covers(earlier, later, earlier_family, later_family):
    if earlier is None:
        return TRUE
    if later_family is not None and later_family.isdisjoint({"ipv4"}):
        return TRUE
    if later is None:
        if later_family is None or "ipv6" in later_family:
            return FALSE
        later = {"mode": "pos", "networks": [ipaddress.IPv4Network("0.0.0.0/0")]}
    if earlier["mode"] == "pos" and later["mode"] == "pos":
        return TRUE if _networks_subset(later["networks"], earlier["networks"]) else FALSE
    if earlier["mode"] == "neg" and later["mode"] == "pos":
        return FALSE if _networks_overlap(later["networks"], earlier["networks"]) else TRUE
    if earlier["mode"] == "pos" and later["mode"] == "neg":
        return _positive_covers_negative_ip(earlier["networks"], later["networks"])
    if earlier["mode"] == "neg" and later["mode"] == "neg":
        return TRUE if _networks_subset(earlier["networks"], later["networks"]) else FALSE
    return UNKNOWN


def _positive_covers_negative_ip(positive, excluded):
    universe = [ipaddress.IPv4Network("0.0.0.0/0")]
    if _networks_subset(universe, positive):
        return TRUE
    witness = _ipv4_witness_outside(positive, excluded)
    if witness is TRUE:
        return FALSE
    if witness is UNKNOWN:
        return UNKNOWN
    return TRUE


def _ipv4_witness_outside(positive, excluded):
    candidates = [
        ipaddress.IPv4Address("0.0.0.0"),
        ipaddress.IPv4Address("255.255.255.255"),
        ipaddress.IPv4Address("192.0.2.1"),
        ipaddress.IPv4Address("10.10.10.10"),
    ]
    for network in list(positive) + list(excluded):
        candidates.append(network.network_address)
        candidates.append(network.broadcast_address)
        if int(network.network_address) > 0:
            candidates.append(ipaddress.IPv4Address(int(network.network_address) - 1))
        if int(network.broadcast_address) < 0xFFFFFFFF:
            candidates.append(ipaddress.IPv4Address(int(network.broadcast_address) + 1))
    for address in candidates:
        in_later = not any(address in network for network in excluded)
        in_earlier = any(address in network for network in positive)
        if in_later and not in_earlier:
            return TRUE
    if _networks_subset(universe_minus_excluded(excluded), positive):
        return FALSE
    return UNKNOWN


def universe_minus_excluded(excluded):
    remaining = [ipaddress.IPv4Network("0.0.0.0/0")]
    for block in excluded:
        leftover = []
        for item in remaining:
            subtracted = _subtract_networks(item, [block])
            if subtracted is UNKNOWN:
                return remaining
            leftover.extend(subtracted)
        remaining = leftover
    return remaining


def _networks_subset(needles, haystack):
    for needle in needles:
        if not any(needle.subnet_of(block) or needle == block for block in haystack):
            if not _network_covered_by_union(needle, haystack):
                return False
    return True


def _network_covered_by_union(needle, haystack):
    remaining = [needle]
    for block in haystack:
        next_remaining = []
        for item in remaining:
            leftover = _subtract_networks(item, [block])
            if leftover is UNKNOWN:
                return False
            next_remaining.extend(leftover)
        remaining = next_remaining
        if not remaining:
            return True
    return not remaining


def _networks_overlap(left, right):
    for first in left:
        for second in right:
            if first.overlaps(second):
                return True
    return False


def _port_covers(earlier, later, earlier_protocol, later_protocol):
    if earlier is None:
        return TRUE
    if later_protocol is not None and later_protocol.isdisjoint({"tcp", "udp"}):
        return TRUE
    if later is None:
        if later_protocol is None or not later_protocol <= {"tcp", "udp"}:
            return FALSE
        later = {"mode": "pos", "ranges": [(0, 65535)]}
    if earlier["mode"] == "pos" and later["mode"] == "pos":
        return TRUE if _ranges_subset(later["ranges"], earlier["ranges"]) else FALSE
    if earlier["mode"] == "neg" and later["mode"] == "pos":
        return FALSE if _ranges_overlap(later["ranges"], earlier["ranges"]) else TRUE
    if earlier["mode"] == "pos" and later["mode"] == "neg":
        return _positive_covers_negative_ports(earlier["ranges"], later["ranges"])
    if earlier["mode"] == "neg" and later["mode"] == "neg":
        return TRUE if _ranges_subset(earlier["ranges"], later["ranges"]) else FALSE
    return UNKNOWN


def _positive_covers_negative_ports(positive, excluded):
    if _ranges_subset([(0, 65535)], positive):
        return TRUE
    for port in range(0, 65536):
        in_later = not any(start <= port <= end for start, end in excluded)
        in_earlier = any(start <= port <= end for start, end in positive)
        if in_later and not in_earlier:
            return FALSE
    return TRUE


def _ranges_subset(needles, haystack):
    for start, end in needles:
        covered = False
        for hay_start, hay_end in haystack:
            if hay_start <= start and end <= hay_end:
                covered = True
                break
        if not covered:
            if not _range_covered_by_union(start, end, haystack):
                return False
    return True


def _range_covered_by_union(start, end, haystack):
    remaining = [(start, end)]
    for hay_start, hay_end in haystack:
        remaining = [
            piece
            for cur_start, cur_end in remaining
            for piece in _subtract_port_range(cur_start, cur_end, [(hay_start, hay_end)])
        ]
        if not remaining:
            return True
    return not remaining


def _ranges_overlap(left, right):
    for first_start, first_end in left:
        for second_start, second_end in right:
            if first_start <= second_end and second_start <= first_end:
                return True
    return False


def _flag_covers(earlier, later, earlier_protocol, later_protocol):
    if earlier is None:
        return TRUE
    if later_protocol is not None and "tcp" not in later_protocol:
        return TRUE
    if later is None:
        if later_protocol is None or later_protocol != {"tcp"}:
            return FALSE
        later = set(TCP_FLAG_COMBINATIONS)
    return TRUE if later <= earlier else FALSE
