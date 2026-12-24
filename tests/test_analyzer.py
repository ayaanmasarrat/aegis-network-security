"""Session 1 tests for the offline Aegis analyzer.

Each mutation copies the fixture in memory and changes one thing.
These tests do not send traffic.
"""

import copy
import hashlib
import json
import os
import tempfile
import unittest

from analyzer.main import analyze_docs, analyze_paths, exit_code_for, format_report, main
from analyzer.parser import InputError, parse_flows, parse_ruleset


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FIXTURE = os.path.join(REPO_ROOT, "tests", "fixtures", "nftables-ruleset.json")
FLOWS = os.path.join(REPO_ROOT, "tests", "expected_flows.json")
FIXTURE_SHA256 = "259e2d60dbd4c562aa6d658c803e954bdac58cbeead12b13ccd691f0eae94368"
RUNTIME_ONLY = {
    "policy-snapshot-match",
    "policy-snapshot-match-final",
    "ipv6-forwarding-disabled",
}


def load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def fixture_copy():
    return copy.deepcopy(load_json(FIXTURE))


def flows_doc():
    return load_json(FLOWS)


def rules_in(data, chain):
    found = []
    for item in data["nftables"]:
        rule = item.get("rule")
        if rule and rule.get("chain") == chain:
            found.append(rule)
    return found


def find_rule(data, chain, comment):
    for rule in rules_in(data, chain):
        if rule.get("comment") == comment:
            return rule
    raise AssertionError("missing rule %s/%s" % (chain, comment))


def find_chain(data, name):
    for item in data["nftables"]:
        chain = item.get("chain")
        if chain and chain.get("name") == name:
            return chain
    raise AssertionError("missing chain %s" % name)


def analyze_mutation(data):
    return analyze_docs(data, flows_doc())


def findings_for(report, flow_id, kind=None):
    found = [item for item in report["findings"] if item.flow_id == flow_id]
    if kind:
        found = [item for item in found if item.kind == kind]
    return found


def result_for(report, flow_id):
    for item in report["results"]:
        if item.flow_id == flow_id:
            return item
    raise AssertionError("missing result %s" % flow_id)


def evaluated_flow_ids(doc):
    return [flow["id"] for flow in doc["flows"] if flow["id"] not in RUNTIME_ONLY]


class AnalyzerSession1Tests(unittest.TestCase):
    def test_genuine_fixture_sha256(self):
        digest = hashlib.sha256()
        with open(FIXTURE, "rb") as handle:
            digest.update(handle.read())
        self.assertEqual(digest.hexdigest(), FIXTURE_SHA256)
        self.assertEqual(os.path.getsize(FIXTURE), 7693)

    def test_approved_export_matches_expected_rules(self):
        report = analyze_paths(FIXTURE, FLOWS)
        text = format_report(report)
        self.assertIn("Session 1 flow evaluation only", text)
        self.assertIn("eligible_flows: 28", text)
        self.assertIn("excluded_runtime_only: 3", text)
        self.assertEqual(report["summary"]["reply_packets"], 2)
        doc = flows_doc()
        self.assertEqual(report["incomplete"], [])
        self.assertEqual(exit_code_for(report), 0)
        for flow in doc["flows"]:
            if flow["id"] in RUNTIME_ONLY:
                result = result_for(report, flow["id"])
                self.assertEqual(result.status, "NOT ANALYZED")
                continue
            result = result_for(report, flow["id"])
            self.assertEqual(result.status, "decided", flow["id"])
            self.assertEqual(result.verdict, flow["expected"], flow["id"])
            self.assertEqual(result.chain, flow["counter"]["chain"], flow["id"])
            self.assertEqual(result.comment, flow["counter"]["comment"], flow["id"])
            if flow.get("established_counter"):
                reply = result_for(report, flow["id"] + " reply")
                self.assertEqual(reply.verdict, "allow")
                self.assertEqual(reply.chain, flow["established_counter"]["chain"])
                self.assertEqual(reply.comment, flow["established_counter"]["comment"])
        self.assertEqual(len(evaluated_flow_ids(doc)), 28)
        self.assertFalse(any(item.kind in ("VIOLATION", "WEAKNESS", "UNKNOWN") for item in report["findings"]))
        analyzed_ids = [item.flow_id for item in report["results"] if item.status == "NOT ANALYZED"]
        self.assertEqual(set(analyzed_ids), RUNTIME_ONLY)

    def test_employee_udp_443_allowed_is_violation(self):
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "forward", "fwd-default-drop")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "forward",
                    "comment": "test-allow-udp-443",
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "fw-emp"}},
                        {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "fw-srv"}},
                        {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 443}},
                        {"accept": None},
                    ],
                }
            },
        )
        report = analyze_mutation(data)
        violations = findings_for(report, "emp-srv-udp-443", "VIOLATION")
        self.assertTrue(violations)
        self.assertEqual(exit_code_for(report), 1)

    def test_server_source_port_443_allowed(self):
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "forward", "fwd-deny-server")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "forward",
                    "comment": "test-allow-sport-443",
                    "expr": [
                        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "sport"}}, "right": 443}},
                        {"accept": None},
                    ],
                }
            },
        )
        report = analyze_mutation(data)
        self.assertTrue(findings_for(report, "srv-emp-tcp-sport-443", "VIOLATION"))
        unknown = result_for(report, "srv-emp-tcp-443")
        self.assertEqual(unknown.status, "UNKNOWN")
        self.assertEqual(exit_code_for(report), 2)

    def test_443_rule_without_interfaces_or_source_allows_guest(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        kept = []
        for expr in rule["expr"]:
            match = expr.get("match", {})
            left = match.get("left", {})
            meta_key = (left.get("meta") or {}).get("key")
            payload = left.get("payload") or {}
            if meta_key in ("iifname", "oifname"):
                continue
            if payload.get("protocol") == "ip" and payload.get("field") == "saddr":
                continue
            kept.append(expr)
        rule["expr"] = kept
        report = analyze_mutation(data)
        self.assertTrue(findings_for(report, "gst-srv-tcp-443", "VIOLATION"))
        self.assertEqual(exit_code_for(report), 1)

    def test_443_rule_below_final_drop_is_violation(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        data["nftables"].remove({"rule": rule})
        data["nftables"].append({"rule": rule})
        report = analyze_mutation(data)
        result = result_for(report, "emp-srv-tcp-443")
        self.assertEqual(result.verdict, "deny")
        self.assertEqual(result.comment, "fwd-default-drop")
        self.assertTrue(findings_for(report, "emp-srv-tcp-443", "VIOLATION"))
        self.assertEqual(exit_code_for(report), 1)

    def test_new_added_to_established_rule_allows_denied_forwards(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-established")
        for expr in rule["expr"]:
            match = expr.get("match")
            if match and (match.get("left") or {}).get("ct", {}).get("key") == "state":
                match["right"] = ["established", "related", "new"]
        report = analyze_mutation(data)
        denied_forwarded = [
            "emp-srv-tcp-22",
            "emp-srv-tcp-8080",
            "emp-srv-udp-443",
            "emp-gst-tcp-443",
            "gst-srv-tcp-443",
            "gst-emp-tcp-443",
            "srv-emp-tcp-443",
            "srv-gst-tcp-443",
            "srv-emp-tcp-sport-443",
            "emp-srv-icmp",
            "gst-srv-icmp",
        ]
        for flow_id in denied_forwarded:
            self.assertTrue(findings_for(report, flow_id, "VIOLATION"), flow_id)
        self.assertEqual(exit_code_for(report), 1)

    def test_forward_policy_accept_without_final_drop_allows_four_flows(self):
        data = fixture_copy()
        find_chain(data, "forward")["policy"] = "accept"
        drop = find_rule(data, "forward", "fwd-default-drop")
        data["nftables"].remove({"rule": drop})
        report = analyze_mutation(data)
        four = [
            "emp-srv-tcp-8080",
            "emp-srv-udp-443",
            "emp-gst-tcp-443",
            "emp-srv-icmp",
        ]
        for flow_id in four:
            result = result_for(report, flow_id)
            self.assertEqual(result.verdict, "allow", flow_id)
            self.assertTrue(findings_for(report, flow_id, "VIOLATION"), flow_id)
        self.assertEqual(exit_code_for(report), 1)

    def test_established_rule_removed_breaks_reply(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-established")
        data["nftables"].remove({"rule": rule})
        report = analyze_mutation(data)
        first = result_for(report, "emp-srv-tcp-443")
        self.assertEqual(first.verdict, "allow")
        self.assertEqual(first.comment, "fwd-allow-443")
        self.assertTrue(findings_for(report, "emp-srv-tcp-443 reply", "VIOLATION"))
        self.assertEqual(exit_code_for(report), 1)

    def test_unsupported_in_unreachable_rule_makes_report_incomplete(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-deny-22")
        rule["expr"].insert(0, {"limit": {"rate": 1, "burst": 1}})
        report = analyze_mutation(data)
        result = result_for(report, "emp-srv-tcp-443")
        self.assertEqual(result.verdict, "allow")
        self.assertEqual(result.comment, "fwd-allow-443")
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

    def test_unsupported_beside_false_condition_does_not_match(self):
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "forward", "fwd-default-drop")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "forward",
                    "comment": "test-guest-limit",
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "fw-gst"}},
                        {"limit": {"rate": 1, "burst": 1}},
                        {"drop": None},
                    ],
                }
            },
        )
        report = analyze_mutation(data)
        result = result_for(report, "emp-srv-tcp-8080")
        self.assertEqual(result.status, "decided")
        self.assertEqual(result.verdict, "deny")
        self.assertEqual(result.comment, "fwd-default-drop")
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

    def test_unsupported_with_other_conditions_true_is_unknown(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        rule["expr"].insert(0, {"limit": {"rate": 1, "burst": 1}})
        report = analyze_mutation(data)
        result = result_for(report, "emp-srv-tcp-443")
        self.assertEqual(result.status, "UNKNOWN")
        self.assertEqual(exit_code_for(report), 2)

    def test_table_flags_are_incomplete(self):
        data = fixture_copy()
        for item in data["nftables"]:
            if "table" in item:
                item["table"]["flags"] = "aegis"
        report = analyze_mutation(data)
        self.assertTrue(any("table flags" in reason for reason in report["incomplete"]))
        self.assertEqual(exit_code_for(report), 2)

    def test_second_table_is_incomplete(self):
        data = fixture_copy()
        data["nftables"].append({"table": {"family": "inet", "name": "other", "handle": 9}})
        report = analyze_mutation(data)
        self.assertTrue(any("second table" in reason for reason in report["incomplete"]))
        self.assertEqual(exit_code_for(report), 2)

    def test_jump_is_incomplete(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-default-drop")
        rule["expr"] = [{"jump": {"target": "forward"}}]
        report = analyze_mutation(data)
        self.assertTrue(any(reason == "jump" for reason in report["incomplete"]))
        self.assertEqual(exit_code_for(report), 2)

    def test_ipv6_does_not_match_ipv4_saddr_negation(self):
        data = fixture_copy()
        ruleset = parse_ruleset(data)
        from analyzer.evaluator import build_packet, evaluate_packet

        flow = None
        for item in flows_doc()["flows"]:
            if item["id"] == "ipv6-to-firewall":
                flow = item
                break
        packet = build_packet(flow, flows_doc()["topology"])
        anti = ruleset.chain_by_hook("prerouting")
        matched = anti.rules[0].matches(packet, anti.prio)
        self.assertIs(matched, False)
        outcome = evaluate_packet(ruleset, packet, flow)
        self.assertEqual(outcome.verdict, "deny")
        self.assertEqual(outcome.comment, "input-deny-ipv6")

    def test_established_related_list_and_set_match_the_same(self):
        data_set = fixture_copy()
        rule = find_rule(data_set, "forward", "fwd-allow-established")
        for expr in rule["expr"]:
            match = expr.get("match")
            if match and (match.get("left") or {}).get("ct", {}).get("key") == "state":
                match["op"] = "=="
                match["right"] = {"set": ["related", "established"]}
        report_list = analyze_paths(FIXTURE, FLOWS)
        report_set = analyze_mutation(data_set)
        reply_list = result_for(report_list, "emp-srv-tcp-443 reply")
        reply_set = result_for(report_set, "emp-srv-tcp-443 reply")
        self.assertEqual(reply_list.verdict, reply_set.verdict)
        self.assertEqual(reply_list.comment, reply_set.comment)
        self.assertEqual(exit_code_for(report_set), 0)

    def test_malformed_json_is_input_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            handle.write("{not json")
            path = handle.name
        try:
            code = main(["--ruleset", path, "--flows", FLOWS])
            self.assertEqual(code, 3)
        finally:
            os.remove(path)

    def test_missing_table_is_input_error(self):
        with self.assertRaises(InputError):
            parse_ruleset({"nftables": [{"metainfo": {"version": "1.0.9"}}]})
        code = None
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump({"nftables": [{"metainfo": {"version": "1.0.9"}}]}, handle)
            path = handle.name
        try:
            code = main(["--ruleset", path, "--flows", FLOWS])
        finally:
            os.remove(path)
        self.assertEqual(code, 3)

    def test_missing_chain_is_input_error(self):
        data = fixture_copy()
        data["nftables"] = [
            item for item in data["nftables"]
            if item.get("chain", {}).get("name") != "forward"
            and item.get("rule", {}).get("chain") != "forward"
        ]
        with self.assertRaises(InputError):
            parse_ruleset(data)

    def test_missing_output_chain_is_input_error(self):
        data = fixture_copy()
        data["nftables"] = [
            item for item in data["nftables"]
            if item.get("chain", {}).get("name") != "output"
        ]
        with self.assertRaises(InputError):
            parse_ruleset(data)

    def test_wrong_deny_rule_is_weakness(self):
        data = fixture_copy()
        rule = find_rule(data, "anti_spoof", "spoof-deny-emp")
        data["nftables"].remove({"rule": rule})
        report = analyze_mutation(data)
        result = result_for(report, "emp-spoof-foreign-source")
        self.assertEqual(result.verdict, "deny")
        self.assertNotEqual(result.comment, "spoof-deny-emp")
        weaknesses = findings_for(report, "emp-spoof-foreign-source", "WEAKNESS")
        self.assertTrue(weaknesses)
        self.assertEqual(exit_code_for(report), 1)

    def test_ipv6_does_not_match_ipv4_icmp_expression(self):
        data = fixture_copy()
        ruleset = parse_ruleset(data)
        from analyzer.evaluator import build_packet
        from analyzer.model import Condition, Packet

        flow = [item for item in flows_doc()["flows"] if item["id"] == "ipv6-to-firewall"][0]
        packet = build_packet(flow, flows_doc()["topology"])
        self.assertEqual(packet.protocol, "ipv6-icmp")
        condition = Condition("icmp_type", "==", "echo-request")
        self.assertIs(condition.evaluate(packet, 0), False)
        ipv4 = Packet(
            nfproto="ipv4",
            iifname="fw-emp",
            protocol="icmp",
            icmp_type="echo-request",
            ct_state="new",
        )
        self.assertIs(condition.evaluate(ipv4, 0), True)
        self.assertIsNotNone(ruleset.chain_by_hook("input"))

    def test_named_set_and_unknown_match_dict_are_incomplete(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        for expr in rule["expr"]:
            match = expr.get("match")
            payload = ((match or {}).get("left") or {}).get("payload") or {}
            if payload.get("field") == "dport":
                match["right"] = "@allowed_ports"
        report = analyze_mutation(data)
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        for expr in rule["expr"]:
            match = expr.get("match")
            payload = ((match or {}).get("left") or {}).get("payload") or {}
            if payload.get("field") == "dport":
                match["right"] = {"map": "x"}
        report = analyze_mutation(data)
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

    def test_supported_prefix_range_and_set_forms(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        for expr in rule["expr"]:
            match = expr.get("match")
            payload = ((match or {}).get("left") or {}).get("payload") or {}
            if payload.get("protocol") == "ip" and payload.get("field") == "saddr":
                match["right"] = {"prefix": {"addr": "10.10.10.10", "len": 32}}
            if payload.get("field") == "dport":
                match["op"] = "=="
                match["right"] = {"set": [443]}
        report = analyze_mutation(data)
        result = result_for(report, "emp-srv-tcp-443")
        self.assertEqual(result.verdict, "allow")
        self.assertEqual(result.comment, "fwd-allow-443")
        self.assertEqual(exit_code_for(report), 0)

        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        for expr in rule["expr"]:
            match = expr.get("match")
            payload = ((match or {}).get("left") or {}).get("payload") or {}
            if payload.get("field") == "dport":
                match["right"] = {"range": [443, 443]}
        report = analyze_mutation(data)
        result = result_for(report, "emp-srv-tcp-443")
        self.assertEqual(result.verdict, "allow")
        self.assertEqual(result.comment, "fwd-allow-443")
        self.assertEqual(exit_code_for(report), 0)

    def test_unexpected_chain_type_and_additional_hook_are_incomplete(self):
        data = fixture_copy()
        find_chain(data, "output")["type"] = "nat"
        report = analyze_mutation(data)
        self.assertTrue(any("chain type" in reason for reason in report["incomplete"]))
        self.assertEqual(exit_code_for(report), 2)
        self.assertTrue(result_for(report, "emp-srv-tcp-443").provisional)

        data = fixture_copy()
        data["nftables"].append(
            {
                "chain": {
                    "family": "inet",
                    "table": "aegis",
                    "name": "post",
                    "type": "filter",
                    "hook": "postrouting",
                    "prio": 0,
                    "policy": "accept",
                }
            }
        )
        report = analyze_mutation(data)
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

    def test_empty_and_malformed_flow_inputs_are_input_errors(self):
        with self.assertRaises(InputError):
            parse_flows({"topology": flows_doc()["topology"], "flows": []})
        with self.assertRaises(InputError):
            parse_flows({"topology": flows_doc()["topology"], "flows": ["bad"]})
        bad = flows_doc()
        bad["flows"][1]["expected"] = "maybe"
        with self.assertRaises(InputError):
            parse_flows(bad)
        bad = flows_doc()
        bad["flows"].append(copy.deepcopy(bad["flows"][1]))
        with self.assertRaises(InputError):
            parse_flows(bad)
        bad = flows_doc()
        bad["flows"][1]["kind"] = "sctp"
        with self.assertRaises(InputError):
            parse_flows(bad)

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump({"topology": flows_doc()["topology"], "flows": []}, handle)
            path = handle.name
        try:
            self.assertEqual(main(["--ruleset", FIXTURE, "--flows", path]), 3)
        finally:
            os.remove(path)

    def test_exit_code_prefers_incomplete_over_violation(self):
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "forward", "fwd-deny-server")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "forward",
                    "comment": "test-allow-sport-443",
                    "expr": [
                        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "sport"}}, "right": 443}},
                        {"accept": None},
                    ],
                }
            },
        )
        report = analyze_mutation(data)
        self.assertTrue(findings_for(report, "srv-emp-tcp-sport-443", "VIOLATION"))
        self.assertEqual(result_for(report, "srv-emp-tcp-443").status, "UNKNOWN")
        self.assertEqual(exit_code_for(report), 2)

    def test_prerouting_oifname_is_unknown(self):
        data = fixture_copy()
        rule = find_rule(data, "anti_spoof", "spoof-deny-emp")
        rule["expr"].insert(
            0,
            {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "fw-srv"}},
        )
        report = analyze_mutation(data)
        result = result_for(report, "emp-spoof-foreign-source")
        self.assertEqual(result.status, "UNKNOWN")
        self.assertEqual(exit_code_for(report), 2)


if __name__ == "__main__":
    unittest.main()
