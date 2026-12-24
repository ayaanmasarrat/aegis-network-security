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

from analyzer.main import analyze_docs, analyze_paths, exit_code_for, format_report, main, report_to_json
from analyzer.model import FALSE, TRUE, UNKNOWN, Condition, Packet, Rule, covers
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
        self.assertIn("Bounded flow evaluation and structural risk analysis.", text)
        self.assertEqual(report["summary"]["structural_violations"], 0)
        self.assertEqual(report["summary"]["structural_weaknesses"], 0)
        self.assertEqual(report["summary"]["structural_unknowns"], 0)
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


def structural_findings(report, kind=None, finding_id=None, comment=None):
    found = list(report.get("structural_findings") or [])
    if kind:
        found = [item for item in found if item.kind == kind]
    if finding_id:
        found = [item for item in found if item.flow_id == finding_id]
    if comment:
        found = [item for item in found if item.comment == comment]
    return found


class AnalyzerDay6Tests(unittest.TestCase):
    def test_approved_ruleset_has_no_structural_violations_or_weaknesses(self):
        report = analyze_paths(FIXTURE, FLOWS)
        self.assertEqual(structural_findings(report, "VIOLATION"), [])
        self.assertEqual(structural_findings(report, "WEAKNESS"), [])
        self.assertEqual(structural_findings(report, "UNKNOWN"), [])
        self.assertTrue(structural_findings(report, "INFO", "structure:output-policy"))
        self.assertEqual(exit_code_for(report), 0)
        text = format_report(report)
        self.assertIn("structural_weaknesses: 0", text)
        self.assertIn("NOT ANALYZED policy-snapshot-match", text)

    def test_forward_policy_accept_with_final_drop_is_weakness(self):
        data = fixture_copy()
        find_chain(data, "forward")["policy"] = "accept"
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", "structure:forward-policy")
        self.assertTrue(findings)
        self.assertEqual(findings[0].chain, "forward")
        self.assertIn("default policy is accept", findings[0].detail)
        result = result_for(report, "emp-srv-tcp-8080")
        self.assertEqual(result.verdict, "deny")
        self.assertEqual(result.comment, "fwd-default-drop")
        self.assertEqual(exit_code_for(report), 1)

    def test_unauthorized_tcp_4443_accept_is_weakness(self):
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "forward", "fwd-default-drop")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "forward",
                    "comment": "test-allow-4443",
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "fw-emp"}},
                        {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "fw-srv"}},
                        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.10.10.10"}},
                        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "10.10.20.10"}},
                        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 4443}},
                        {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}},
                        {"accept": None},
                    ],
                }
            },
        )
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", comment="test-allow-4443")
        self.assertTrue(findings)
        self.assertEqual(findings[0].chain, "forward")
        self.assertIn("unapproved or broader", findings[0].detail)
        self.assertEqual(result_for(report, "emp-srv-tcp-443").comment, "fwd-allow-443")
        self.assertEqual(exit_code_for(report), 1)

    def test_employee_anti_spoof_widened_to_slash_24_is_weakness(self):
        data = fixture_copy()
        rule = find_rule(data, "anti_spoof", "spoof-deny-emp")
        for expr in rule["expr"]:
            match = expr.get("match")
            payload = ((match or {}).get("left") or {}).get("payload") or {}
            if payload.get("field") == "saddr":
                match["right"] = {"prefix": {"addr": "10.10.10.0", "len": 24}}
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", "structure:anti-spoof-employee")
        self.assertTrue(findings)
        self.assertEqual(findings[0].comment, "spoof-deny-emp")
        unused = result_for(report, "emp-spoof-unused-same-subnet")
        self.assertEqual(unused.verdict, "deny")
        self.assertNotEqual(unused.comment, "spoof-deny-emp")
        self.assertEqual(exit_code_for(report), 1)

    def test_guest_anti_spoof_removed_is_weakness(self):
        data = fixture_copy()
        rule = find_rule(data, "anti_spoof", "spoof-deny-gst")
        data["nftables"].remove({"rule": rule})
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", "structure:anti-spoof-guest")
        self.assertTrue(findings)
        self.assertIn("fw-gst", findings[0].detail)
        self.assertEqual(exit_code_for(report), 1)

    def test_early_prerouting_accept_bypasses_anti_spoofing(self):
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "anti_spoof", "spoof-deny-emp")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "anti_spoof",
                    "comment": "test-prerouting-accept",
                    "expr": [{"accept": None}],
                }
            },
        )
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", "structure:prerouting-accept")
        self.assertTrue(findings)
        self.assertEqual(findings[0].comment, "test-prerouting-accept")
        self.assertEqual(findings[0].position, 1)
        self.assertTrue(structural_findings(report, "WEAKNESS", "structure:anti-spoof-employee"))
        self.assertEqual(exit_code_for(report), 1)

    def test_tcp_443_without_syn_is_weakness(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        rule["expr"] = [
            expr for expr in rule["expr"]
            if "&" not in ((expr.get("match") or {}).get("left") or {})
        ]
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", "structure:tcp-443")
        self.assertTrue(findings)
        self.assertEqual(findings[0].comment, "fwd-allow-443")
        self.assertIn("initiating SYN", findings[0].detail)
        self.assertEqual(result_for(report, "emp-srv-tcp-443").verdict, "allow")
        self.assertEqual(exit_code_for(report), 1)

    def test_tcp_443_below_unconditional_drop_is_shadowed(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        data["nftables"].remove({"rule": rule})
        data["nftables"].append({"rule": rule})
        report = analyze_mutation(data)
        result = result_for(report, "emp-srv-tcp-443")
        self.assertEqual(result.verdict, "deny")
        self.assertEqual(result.comment, "fwd-default-drop")
        self.assertTrue(findings_for(report, "emp-srv-tcp-443", "VIOLATION"))
        shadowed = [
            item for item in structural_findings(report, "WEAKNESS")
            if item.comment == "fwd-allow-443" and "shadowed" in item.detail
        ]
        self.assertTrue(shadowed)
        self.assertIn("fwd-default-drop", shadowed[0].detail)
        self.assertEqual(exit_code_for(report), 1)

    def test_ipv6_drop_after_accept_is_weakness(self):
        data = fixture_copy()
        rule = find_rule(data, "input", "input-deny-ipv6")
        data["nftables"].remove({"rule": rule})
        insert_at = data["nftables"].index({"rule": find_rule(data, "input", "input-allow-established")})
        data["nftables"].insert(insert_at + 1, {"rule": rule})
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", "structure:input-ipv6")
        self.assertTrue(findings)
        self.assertTrue(
            any(item.comment in ("input-allow-lo", "input-allow-established") for item in findings)
        )
        self.assertEqual(exit_code_for(report), 1)

    def test_established_rule_with_new_is_weakness(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-established")
        for expr in rule["expr"]:
            match = expr.get("match")
            if match and (match.get("left") or {}).get("ct", {}).get("key") == "state":
                match["right"] = ["established", "related", "new"]
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", comment="fwd-allow-established")
        self.assertTrue(findings)
        self.assertEqual(exit_code_for(report), 1)

    def test_unconstrained_loopback_accept_is_weakness(self):
        data = fixture_copy()
        rule = find_rule(data, "input", "input-allow-lo")
        rule["expr"] = [expr for expr in rule["expr"] if "match" not in expr]
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", comment="input-allow-lo")
        self.assertTrue(findings)
        self.assertEqual(exit_code_for(report), 1)

    def test_counter_only_drops_are_not_weaknesses(self):
        report = analyze_paths(FIXTURE, FLOWS)
        weaknesses = structural_findings(report, "WEAKNESS")
        self.assertFalse(any(item.comment == "fwd-default-drop" for item in weaknesses))
        self.assertFalse(any(item.comment == "input-default-drop" for item in weaknesses))
        info = structural_findings(report, "INFO")
        self.assertTrue(any(item.comment == "fwd-deny-22" for item in info))
        self.assertEqual(exit_code_for(report), 0)

    def test_covers_true_false_and_unknown(self):
        ruleset = parse_ruleset(fixture_copy())
        forward = ruleset.chains["forward"]
        default_drop = [rule for rule in forward.rules if rule.comment == "fwd-default-drop"][0]
        allow_443 = [rule for rule in forward.rules if rule.comment == "fwd-allow-443"][0]
        deny_22 = [rule for rule in forward.rules if rule.comment == "fwd-deny-22"][0]
        self.assertIs(covers(default_drop, allow_443, forward.prio), TRUE)
        self.assertIs(covers(allow_443, deny_22, forward.prio), FALSE)
        self.assertIs(covers(deny_22, allow_443, forward.prio), FALSE)
        unsupported = parse_ruleset(fixture_copy())
        rule = unsupported.chains["forward"].rules[0]
        rule.unsupported = True
        self.assertIs(covers(rule, allow_443, forward.prio), UNKNOWN)

    def test_unsupported_semantics_are_not_clean(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-deny-22")
        rule["expr"].insert(0, {"limit": {"rate": 1, "burst": 1}})
        report = analyze_mutation(data)
        self.assertTrue(report["incomplete"])
        self.assertTrue(any(item.kind == "UNKNOWN" for item in report["structural_findings"]))
        self.assertEqual(exit_code_for(report), 2)

    def test_json_report_contains_hashes_findings_and_exclusions(self):
        report = analyze_paths(FIXTURE, FLOWS)
        payload = json.loads(report_to_json(report))
        self.assertEqual(payload["ruleset_sha256"], FIXTURE_SHA256)
        self.assertEqual(len(payload["flows_sha256"]), 64)
        self.assertEqual(payload["exit_code"], 0)
        self.assertEqual(payload["totals"]["eligible_flows"], 28)
        self.assertEqual(payload["totals"]["excluded_runtime_only"], 3)
        self.assertEqual(
            {item["id"] for item in payload["runtime_only_exclusions"]},
            RUNTIME_ONLY,
        )
        self.assertIn("structural_findings", payload)
        self.assertIn("flow_results", payload)
        self.assertTrue(any(item["kind"] == "INFO" for item in payload["structural_findings"]))
        self.assertEqual(payload["totals"]["structural_weaknesses"], 0)

    def test_nested_flow_value_is_input_error(self):
        bad = flows_doc()
        bad["flows"][1]["source"]["address"] = {"value": "10.10.10.10"}
        with self.assertRaises(InputError):
            parse_flows(bad)

    def test_malformed_nested_ruleset_object_is_incomplete_or_input_error(self):
        data = fixture_copy()
        data["nftables"].append({"rule": "bad"})
        report = analyze_mutation(data)
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

    def test_info_only_does_not_change_exit_code(self):
        report = analyze_paths(FIXTURE, FLOWS)
        self.assertTrue(any(item.kind == "INFO" for item in report["findings"]))
        self.assertFalse(any(item.kind in ("VIOLATION", "WEAKNESS", "UNKNOWN") for item in report["findings"]))
        self.assertEqual(exit_code_for(report), 0)

    def test_incomplete_precedes_structural_weakness(self):
        data = fixture_copy()
        find_chain(data, "forward")["policy"] = "accept"
        rule = find_rule(data, "forward", "fwd-deny-22")
        rule["expr"].insert(0, {"limit": {"rate": 1, "burst": 1}})
        report = analyze_mutation(data)
        self.assertTrue(structural_findings(report, "WEAKNESS", "structure:forward-policy"))
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)


class AnalyzerDay6CorrectionTests(unittest.TestCase):
    def test_guest_ack_accept_is_structural_weakness(self):
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "forward", "fwd-default-drop")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "forward",
                    "comment": "test-guest-ack",
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "fw-gst"}},
                        {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "fw-srv"}},
                        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 443}},
                        {"match": {"op": "==", "left": {"&": [{"payload": {"protocol": "tcp", "field": "flags"}}, ["fin", "syn", "rst", "ack"]]}, "right": "ack"}},
                        {"accept": None},
                    ],
                }
            },
        )
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", comment="test-guest-ack")
        self.assertTrue(findings)
        self.assertEqual(findings[0].provenance, "structural")
        self.assertEqual(findings[0].chain, "forward")
        self.assertEqual(exit_code_for(report), 1)

    def test_ipv6_drop_does_not_cover_ipv4_ack_rule(self):
        ruleset = parse_ruleset(fixture_copy())
        ipv6_drop = [rule for rule in ruleset.chains["forward"].rules if rule.comment == "fwd-deny-ipv6"][0]
        ack_rule = Rule(
            chain="forward",
            comment="ipv4-ack",
            position=99,
            conditions=[
                Condition("nfproto", "==", "ipv4"),
                Condition("tcp_flags", "==", (["fin", "syn", "rst", "ack"], "ack")),
            ],
            verdict="drop",
        )
        self.assertIs(covers(ipv6_drop, ack_rule, 0), FALSE)

    def test_established_accept_does_not_shadow_new_syn_ack_drop(self):
        ruleset = parse_ruleset(fixture_copy())
        established = [rule for rule in ruleset.chains["forward"].rules if rule.comment == "fwd-allow-established"][0]
        syn_ack_drop = Rule(
            chain="forward",
            comment="new-syn-ack-drop",
            position=99,
            conditions=[
                Condition("ct_state", "in", "new"),
                Condition("tcp_flags", "==", (["fin", "syn", "rst", "ack"], ["syn", "ack"])),
            ],
            verdict="drop",
        )
        self.assertIs(covers(established, syn_ack_drop, 0), FALSE)
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "forward", "fwd-allow-443")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "forward",
                    "comment": "test-new-syn-ack-drop",
                    "expr": [
                        {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}},
                        {"match": {"op": "==", "left": {"&": [{"payload": {"protocol": "tcp", "field": "flags"}}, ["fin", "syn", "rst", "ack"]]}, "right": ["syn", "ack"]}},
                        {"drop": None},
                    ],
                }
            },
        )
        report = analyze_mutation(data)
        shadowed = [
            item for item in structural_findings(report)
            if item.comment == "test-new-syn-ack-drop" and "shadowed" in item.detail
        ]
        self.assertEqual(shadowed, [])

    def test_icmp_negation_of_all_recognized_types_is_weakness(self):
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "input", "input-default-drop")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "input",
                    "comment": "test-icmp-not-recognized",
                    "expr": [
                        {"match": {"op": "!=", "left": {"payload": {"protocol": "icmp", "field": "type"}}, "right": "echo-reply"}},
                        {"match": {"op": "!=", "left": {"payload": {"protocol": "icmp", "field": "type"}}, "right": "destination-unreachable"}},
                        {"match": {"op": "!=", "left": {"payload": {"protocol": "icmp", "field": "type"}}, "right": "echo-request"}},
                        {"match": {"op": "!=", "left": {"payload": {"protocol": "icmp", "field": "type"}}, "right": "time-exceeded"}},
                        {"accept": None},
                    ],
                }
            },
        )
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", comment="test-icmp-not-recognized")
        self.assertTrue(findings)
        self.assertEqual(findings[0].provenance, "structural")
        self.assertEqual(exit_code_for(report), 1)

    def test_widened_icmp_exception_by_negation_is_weakness(self):
        data = fixture_copy()
        rule = find_rule(data, "input", "input-allow-icmp-emp")
        for expr in rule["expr"]:
            match = expr.get("match")
            payload = ((match or {}).get("left") or {}).get("payload") or {}
            if payload.get("field") == "type":
                match["op"] = "!="
                match["right"] = "echo-reply"
        report = analyze_mutation(data)
        findings = structural_findings(report, "WEAKNESS", comment="input-allow-icmp-emp")
        self.assertTrue(findings)
        self.assertEqual(findings[0].provenance, "structural")
        self.assertEqual(exit_code_for(report), 1)

    def test_ambiguous_ct_state_lists_are_incomplete(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-established")
        for expr in rule["expr"]:
            match = expr.get("match")
            if match and (match.get("left") or {}).get("ct", {}).get("key") == "state":
                match["op"] = "!="
                match["right"] = ["established", "related"]
        report = analyze_mutation(data)
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-established")
        for expr in rule["expr"]:
            match = expr.get("match")
            if match and (match.get("left") or {}).get("ct", {}).get("key") == "state":
                match["op"] = "=="
                match["right"] = ["established", "related"]
        report = analyze_mutation(data)
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-established")
        for expr in rule["expr"]:
            match = expr.get("match")
            if match and (match.get("left") or {}).get("ct", {}).get("key") == "state":
                match["op"] = "in"
                match["right"] = ["established", "related"]
        report = analyze_mutation(data)
        self.assertEqual(exit_code_for(report), 0)

    def test_extra_payload_keys_are_incomplete(self):
        data = fixture_copy()
        rule = find_rule(data, "forward", "fwd-allow-443")
        for expr in rule["expr"]:
            payload = ((expr.get("match") or {}).get("left") or {}).get("payload")
            if payload and payload.get("field") == "dport":
                payload["tunnel"] = "vxlan"
        report = analyze_mutation(data)
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

    def test_output_drop_or_default_drop_is_incomplete(self):
        data = fixture_copy()
        find_chain(data, "output")["policy"] = "drop"
        report = analyze_mutation(data)
        findings = structural_findings(report, "UNKNOWN", "structure:output-policy")
        self.assertTrue(findings)
        self.assertEqual(findings[0].provenance, "structural")
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

        data = fixture_copy()
        data["nftables"].append(
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "output",
                    "comment": "test-output-drop",
                    "expr": [{"drop": None}],
                }
            }
        )
        report = analyze_mutation(data)
        findings = structural_findings(report, "UNKNOWN", "structure:output-policy")
        self.assertTrue(findings)
        self.assertEqual(findings[0].comment, "test-output-drop")
        self.assertEqual(exit_code_for(report), 2)

    def test_malformed_comment_nested_json_and_cli_are_input_errors(self):
        data = fixture_copy()
        find_rule(data, "forward", "fwd-allow-443")["comment"] = 443
        with self.assertRaises(InputError):
            parse_ruleset(data)

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            handle.write("[" * 200 + "]" * 200)
            path = handle.name
        try:
            self.assertEqual(main(["--ruleset", path, "--flows", FLOWS]), 3)
        finally:
            os.remove(path)

        self.assertEqual(main(["--not-a-real-option"]), 3)

    def test_json_out_refuses_to_overwrite_input(self):
        before = hashlib.sha256()
        with open(FIXTURE, "rb") as handle:
            before.update(handle.read())
        code = main(["--ruleset", FIXTURE, "--flows", FLOWS, "--json-out", FIXTURE])
        self.assertEqual(code, 3)
        after = hashlib.sha256()
        with open(FIXTURE, "rb") as handle:
            after.update(handle.read())
        self.assertEqual(before.hexdigest(), after.hexdigest())
        self.assertEqual(after.hexdigest(), FIXTURE_SHA256)

    def test_equivalent_anti_spoof_prefix_is_not_a_false_weakness(self):
        data = fixture_copy()
        rule = find_rule(data, "anti_spoof", "spoof-deny-emp")
        for expr in rule["expr"]:
            match = expr.get("match")
            payload = ((match or {}).get("left") or {}).get("payload") or {}
            if payload.get("field") == "saddr":
                match["right"] = {"prefix": {"addr": "10.10.10.10", "len": 32}}
        report = analyze_mutation(data)
        self.assertEqual(structural_findings(report, "WEAKNESS", "structure:anti-spoof-employee"), [])
        self.assertEqual(exit_code_for(report), 0)

    def test_true_coverage_agrees_with_packet_evaluator(self):
        ruleset = parse_ruleset(fixture_copy())
        packets = [
            Packet(nfproto="ipv4", iifname="fw-emp", oifname="fw-srv", saddr="10.10.10.10", daddr="10.10.20.10", protocol="tcp", dport=443, ct_state="new", tcp_flags={"syn"}, oif_known=True),
            Packet(nfproto="ipv4", iifname="fw-srv", oifname="fw-emp", saddr="10.10.20.10", daddr="10.10.10.10", protocol="tcp", sport=443, dport=50000, ct_state="established", tcp_flags={"syn", "ack"}, oif_known=True),
            Packet(nfproto="ipv4", iifname="fw-gst", oifname="fw-srv", saddr="10.10.30.10", daddr="10.10.20.10", protocol="tcp", dport=443, ct_state="new", tcp_flags={"ack"}, oif_known=True),
            Packet(nfproto="ipv6", iifname="fw-emp", protocol="ipv6-icmp", icmp_type="echo-request", ct_state="new"),
            Packet(nfproto="ipv4", iifname="fw-emp", saddr="10.10.10.10", daddr="10.10.10.1", protocol="icmp", icmp_type="echo-request", ct_state="new"),
            Packet(nfproto="ipv4", iifname="lo", protocol="tcp", dport=22, ct_state="new", tcp_flags={"syn"}),
        ]
        for chain in ruleset.chains.values():
            for index, earlier in enumerate(chain.rules):
                for later in chain.rules[index + 1 :]:
                    if covers(earlier, later, chain.prio) is not TRUE:
                        continue
                    for packet in packets:
                        if later.matches(packet, chain.prio) is TRUE:
                            self.assertIs(earlier.matches(packet, chain.prio), TRUE)

    def test_prerouting_ct_state_is_incomplete_even_if_unreached(self):
        data = fixture_copy()
        rule = find_rule(data, "anti_spoof", "spoof-deny-gst")
        rule["expr"].insert(0, {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}})
        report = analyze_mutation(data)
        self.assertTrue(report["incomplete"])
        self.assertTrue(any(item.provisional for item in report["results"] if item.status != "NOT ANALYZED"))
        self.assertEqual(exit_code_for(report), 2)

    def test_json_report_includes_analysis_type_and_reply_weaknesses(self):
        report = analyze_paths(FIXTURE, FLOWS)
        payload = json.loads(report_to_json(report))
        self.assertEqual(payload["analysis_type"], "offline static analysis, no traffic sent")
        self.assertEqual(payload["totals"]["reply_weaknesses"], 0)
        self.assertFalse(payload["provisional"])
        text = format_report(report)
        self.assertIn("reply_weaknesses: 0", text)
        self.assertIn("provisional: no", text)

    def test_safe_prerouting_accept_is_not_reported_as_bypass(self):
        data = fixture_copy()
        insert_at = data["nftables"].index({"rule": find_rule(data, "anti_spoof", "spoof-deny-emp")})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "anti_spoof",
                    "comment": "test-safe-prerouting-accept",
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "fw-emp"}},
                        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.10.10.10"}},
                        {"accept": None},
                    ],
                }
            },
        )
        report = analyze_mutation(data)
        bypass = [
            item for item in structural_findings(report, "WEAKNESS", "structure:prerouting-accept")
            if item.comment == "test-safe-prerouting-accept"
        ]
        self.assertEqual(bypass, [])
        self.assertEqual(structural_findings(report, "UNKNOWN", "structure:prerouting-accept"), [])
        self.assertEqual(exit_code_for(report), 0)

    def _insert_prerouting_accept(self, data, comment, expr, before_comment="spoof-deny-emp"):
        insert_at = data["nftables"].index({"rule": find_rule(data, "anti_spoof", before_comment)})
        data["nftables"].insert(
            insert_at,
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "anti_spoof",
                    "comment": comment,
                    "expr": expr,
                }
            },
        )

    def test_guest_tcp_443_prerouting_accept_is_unknown(self):
        data = fixture_copy()
        self._insert_prerouting_accept(
            data,
            "test-guest-443-prerouting",
            [
                {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "fw-gst"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 443}},
                {"accept": None},
            ],
        )
        report = analyze_mutation(data)
        findings = structural_findings(report, "UNKNOWN", "structure:prerouting-accept")
        self.assertTrue(findings)
        self.assertEqual(findings[0].comment, "test-guest-443-prerouting")
        self.assertEqual(findings[0].provenance, "structural")
        self.assertEqual(findings[0].chain, "anti_spoof")
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

    def test_guest_interface_employee_source_prerouting_accept_is_unknown(self):
        data = fixture_copy()
        self._insert_prerouting_accept(
            data,
            "test-gst-emp-source",
            [
                {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "fw-gst"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.10.10.10"}},
                {"accept": None},
            ],
        )
        report = analyze_mutation(data)
        findings = structural_findings(report, "UNKNOWN", "structure:prerouting-accept")
        self.assertTrue(findings)
        self.assertEqual(findings[0].comment, "test-gst-emp-source")
        self.assertEqual(findings[0].provenance, "structural")
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

    def test_employee_source_without_interface_prerouting_accept_is_unknown(self):
        data = fixture_copy()
        self._insert_prerouting_accept(
            data,
            "test-emp-source-no-iface",
            [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.10.10.10"}},
                {"accept": None},
            ],
        )
        report = analyze_mutation(data)
        findings = structural_findings(report, "UNKNOWN", "structure:prerouting-accept")
        self.assertTrue(findings)
        self.assertEqual(findings[0].comment, "test-emp-source-no-iface")
        self.assertEqual(findings[0].provenance, "structural")
        self.assertTrue(report["incomplete"])
        self.assertEqual(exit_code_for(report), 2)

    def test_prerouting_accept_after_anti_spoof_drops_is_clean(self):
        data = fixture_copy()
        data["nftables"].append(
            {
                "rule": {
                    "family": "inet",
                    "table": "aegis",
                    "chain": "anti_spoof",
                    "comment": "test-after-anti-spoof",
                    "expr": [{"accept": None}],
                }
            }
        )
        report = analyze_mutation(data)
        self.assertEqual(structural_findings(report, "WEAKNESS", "structure:prerouting-accept"), [])
        self.assertEqual(structural_findings(report, "UNKNOWN", "structure:prerouting-accept"), [])
        self.assertEqual(exit_code_for(report), 0)

    def test_json_out_refuses_existing_destination_and_dangling_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            existing = os.path.join(directory, "existing-report.json")
            with open(existing, "w", encoding="utf-8") as handle:
                handle.write("keep-me\n")
            code = main(["--ruleset", FIXTURE, "--flows", FLOWS, "--json-out", existing])
            self.assertEqual(code, 3)
            with open(existing, "r", encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "keep-me\n")

            link = os.path.join(directory, "dangling-report.json")
            try:
                os.symlink(os.path.join(directory, "missing-target.json"), link)
            except (OSError, NotImplementedError, AttributeError):
                self.skipTest("symbolic links are not supported in this environment")
            code = main(["--ruleset", FIXTURE, "--flows", FLOWS, "--json-out", link])
            self.assertEqual(code, 3)
            self.assertTrue(os.path.lexists(link))
            self.assertFalse(os.path.exists(os.path.join(directory, "missing-target.json")))


if __name__ == "__main__":
    unittest.main()

