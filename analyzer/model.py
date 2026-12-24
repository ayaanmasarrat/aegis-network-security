"""Shared nftables rule model and three-valued matching.

checks.py and evaluator.py must use this module. They must not interpret
nftables JSON on their own. Full covers() logic is deferred to Session 2.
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
        if self.kind == "ct_state" and chain_prio is not None and chain_prio <= -200:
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
            return _match_protocol_field(packet, "icmp", packet.icmp_type, self.op, self.value)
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
