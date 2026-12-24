"""Session 1 command-line runner for the offline Aegis analyzer."""

import argparse
import hashlib
import os
import sys

from analyzer.evaluator import evaluate_flows
from analyzer.parser import InputError, load_json_file, parse_flows, parse_ruleset


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_RULESET = os.path.join(REPO_ROOT, "tests", "fixtures", "nftables-ruleset.json")
DEFAULT_FLOWS = os.path.join(REPO_ROOT, "tests", "expected_flows.json")
RUNTIME_ONLY_STATUS = "NOT ANALYZED"


def sha256_file(path):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except OSError as exc:
        raise InputError("Could not read %s: %s" % (path, exc)) from exc
    return digest.hexdigest()


def analyze_docs(ruleset_data, flows_data, ruleset_sha256="", flows_sha256=""):
    ruleset = parse_ruleset(ruleset_data)
    flows_doc = parse_flows(flows_data)
    results, findings, incomplete = evaluate_flows(ruleset, flows_doc)
    return {
        "ruleset_sha256": ruleset_sha256,
        "flows_sha256": flows_sha256,
        "results": results,
        "findings": findings,
        "incomplete": incomplete,
        "summary": _summary(results, findings),
    }


def analyze_paths(ruleset_path, flows_path):
    return analyze_docs(
        load_json_file(ruleset_path),
        load_json_file(flows_path),
        sha256_file(ruleset_path),
        sha256_file(flows_path),
    )


def exit_code_for(report):
    if report["incomplete"] or any(item.kind == "UNKNOWN" for item in report["findings"]):
        return 2
    if any(item.kind in ("VIOLATION", "WEAKNESS") for item in report["findings"]):
        return 1
    return 0


def format_report(report):
    summary = report["summary"]
    lines = [
        "Static analysis, no traffic sent",
        "Session 1 flow evaluation only. Structural risk analysis is not included.",
        "ruleset_sha256: %s" % report["ruleset_sha256"],
        "flows_sha256: %s" % report["flows_sha256"],
        "eligible_flows: %s" % summary["eligible_flows"],
        "excluded_runtime_only: %s" % summary["excluded_runtime_only"],
        "matched: %s" % summary["matched"],
        "violations: %s" % summary["violations"],
        "weaknesses: %s" % summary["weaknesses"],
        "unknowns: %s" % summary["unknowns"],
        "reply_packets: %s" % summary["reply_packets"],
        "reply_matched: %s" % summary["reply_matched"],
        "reply_violations: %s" % summary["reply_violations"],
        "reply_unknowns: %s" % summary["reply_unknowns"],
    ]
    for result in report["results"]:
        prefix = "PROVISIONAL " if result.provisional else ""
        if result.status == RUNTIME_ONLY_STATUS:
            lines.append("%sNOT ANALYZED %s: %s" % (prefix, result.flow_id, result.detail))
            continue
        expected_rule = _rule_id(result.expected_chain, result.expected_comment)
        observed_rule = _rule_id(result.chain, result.comment)
        position = result.position if result.position is not None else "-"
        if result.status == "UNKNOWN":
            lines.append(
                "%sUNKNOWN %s expected %s %s observed UNKNOWN position %s: %s"
                % (prefix, result.flow_id, result.expected_verdict, expected_rule, position, result.detail)
            )
        else:
            lines.append(
                "%sFLOW %s expected %s %s observed %s %s position %s"
                % (
                    prefix,
                    result.flow_id,
                    result.expected_verdict,
                    expected_rule,
                    result.verdict,
                    observed_rule,
                    position,
                )
            )
    for finding in report["findings"]:
        lines.append("%s %s: %s" % (finding.kind, finding.flow_id, finding.detail))
    if report["incomplete"]:
        lines.append("INCOMPLETE: %s" % "; ".join(report["incomplete"]))
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline Aegis nftables analyzer")
    parser.add_argument("--ruleset", default=DEFAULT_RULESET)
    parser.add_argument("--flows", default=DEFAULT_FLOWS)
    args = parser.parse_args(argv)
    try:
        report = analyze_paths(args.ruleset, args.flows)
    except InputError as exc:
        sys.stderr.write("INPUT ERROR: %s\n" % exc)
        return 3
    sys.stdout.write(format_report(report))
    return exit_code_for(report)


def _summary(results, findings):
    eligible = [item for item in results if item.status != RUNTIME_ONLY_STATUS and not item.reply]
    replies = [item for item in results if item.reply]
    excluded = [item for item in results if item.status == RUNTIME_ONLY_STATUS]
    finding_ids = {}
    for finding in findings:
        finding_ids.setdefault(finding.flow_id, set()).add(finding.kind)

    def matched(item):
        kinds = finding_ids.get(item.flow_id, set())
        return item.status == "decided" and not kinds

    return {
        "eligible_flows": len(eligible),
        "excluded_runtime_only": len(excluded),
        "matched": sum(1 for item in eligible if matched(item)),
        "violations": sum(1 for item in findings if item.kind == "VIOLATION" and not str(item.flow_id).endswith(" reply")),
        "weaknesses": sum(1 for item in findings if item.kind == "WEAKNESS" and not str(item.flow_id).endswith(" reply")),
        "unknowns": sum(1 for item in eligible if item.status == "UNKNOWN"),
        "reply_packets": len(replies),
        "reply_matched": sum(1 for item in replies if matched(item)),
        "reply_violations": sum(1 for item in findings if item.kind == "VIOLATION" and str(item.flow_id).endswith(" reply")),
        "reply_unknowns": sum(1 for item in replies if item.status == "UNKNOWN"),
    }


def _rule_id(chain, comment):
    if not chain:
        return "-"
    return "%s/%s" % (chain, comment or "policy")


if __name__ == "__main__":
    sys.exit(main())
