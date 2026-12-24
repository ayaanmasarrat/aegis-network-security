"""Command-line runner for the offline Aegis analyzer."""

import argparse
import hashlib
import json
import os
import sys

from analyzer.checks import run_checks
from analyzer.evaluator import evaluate_flows
from analyzer.parser import InputError, load_json_file, parse_flows, parse_ruleset


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_RULESET = os.path.join(REPO_ROOT, "tests", "fixtures", "nftables-ruleset.json")
DEFAULT_FLOWS = os.path.join(REPO_ROOT, "tests", "expected_flows.json")
PROTECTED_OUTPUT_PATHS = (
    DEFAULT_RULESET,
    DEFAULT_FLOWS,
    os.path.join(REPO_ROOT, "firewall", "aegis.approved.txt"),
    os.path.join(REPO_ROOT, "firewall", "aegis.nft"),
)
RUNTIME_ONLY_STATUS = "NOT ANALYZED"
ANALYSIS_TYPE = "offline static analysis, no traffic sent"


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
    results, flow_findings, incomplete = evaluate_flows(ruleset, flows_doc)
    structural_findings, structural_incomplete = run_checks(ruleset, flows_doc)
    for reason in structural_incomplete:
        if reason not in incomplete:
            incomplete.append(reason)
    findings = list(flow_findings) + list(structural_findings)
    for finding in findings:
        if finding.kind == "UNKNOWN":
            reason = "unknown finding %s" % finding.flow_id
            if reason not in incomplete:
                incomplete.append(reason)
    for result in results:
        if result.status == "UNKNOWN":
            reason = "unresolved result %s" % result.flow_id
            if reason not in incomplete:
                incomplete.append(reason)
    provisional = bool(incomplete or ruleset.globally_unsupported or any(item.kind == "UNKNOWN" for item in findings))
    if provisional:
        for result in results:
            if result.status != RUNTIME_ONLY_STATUS:
                result.provisional = True
        for finding in findings:
            finding.provisional = True
    report = {
        "analysis_type": ANALYSIS_TYPE,
        "ruleset_sha256": ruleset_sha256,
        "flows_sha256": flows_sha256,
        "results": results,
        "findings": findings,
        "flow_findings": flow_findings,
        "structural_findings": structural_findings,
        "incomplete": incomplete,
        "provisional": provisional,
        "summary": _summary(results, flow_findings, structural_findings, incomplete, provisional),
    }
    report["exit_code"] = exit_code_for(report)
    return report


def analyze_paths(ruleset_path, flows_path):
    return analyze_docs(
        load_json_file(ruleset_path),
        load_json_file(flows_path),
        sha256_file(ruleset_path),
        sha256_file(flows_path),
    )


def exit_code_for(report):
    findings = report.get("findings") or []
    if report.get("incomplete") or any(item.kind == "UNKNOWN" for item in findings):
        return 2
    if any(item.kind in ("VIOLATION", "WEAKNESS") for item in findings):
        return 1
    return 0


def format_report(report):
    summary = report["summary"]
    lines = [
        "Static analysis, no traffic sent",
        "analysis_type: %s" % report.get("analysis_type", ANALYSIS_TYPE),
        "Bounded flow evaluation and structural risk analysis.",
        "provisional: %s" % ("yes" if report.get("provisional") else "no"),
        "ruleset_sha256: %s" % report["ruleset_sha256"],
        "flows_sha256: %s" % report["flows_sha256"],
        "eligible_flows: %s" % summary["eligible_flows"],
        "excluded_runtime_only: %s" % summary["excluded_runtime_only"],
        "matched: %s" % summary["matched"],
        "flow_violations: %s" % summary["flow_violations"],
        "flow_weaknesses: %s" % summary["flow_weaknesses"],
        "flow_unknowns: %s" % summary["flow_unknowns"],
        "reply_packets: %s" % summary["reply_packets"],
        "reply_matched: %s" % summary["reply_matched"],
        "reply_violations: %s" % summary["reply_violations"],
        "reply_weaknesses: %s" % summary["reply_weaknesses"],
        "reply_unknowns: %s" % summary["reply_unknowns"],
        "provisional_results: %s" % summary["provisional_results"],
        "provisional_findings: %s" % summary["provisional_findings"],
        "structural_violations: %s" % summary["structural_violations"],
        "structural_weaknesses: %s" % summary["structural_weaknesses"],
        "structural_unknowns: %s" % summary["structural_unknowns"],
        "structural_info: %s" % summary["structural_info"],
        "exit_code: %s" % report.get("exit_code", exit_code_for(report)),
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
    for finding in report.get("flow_findings") or []:
        lines.append(_format_finding(finding))
    lines.append("Structural findings:")
    structural = report.get("structural_findings") or []
    if not structural:
        lines.append("none")
    for finding in structural:
        lines.append(_format_finding(finding))
    if report["incomplete"]:
        lines.append("INCOMPLETE: %s" % "; ".join(report["incomplete"]))
    return "\n".join(lines) + "\n"


def report_to_json(report):
    payload = {
        "analysis_type": report.get("analysis_type", ANALYSIS_TYPE),
        "ruleset_sha256": report["ruleset_sha256"],
        "flows_sha256": report["flows_sha256"],
        "provisional": report.get("provisional", False),
        "exit_code": report.get("exit_code", exit_code_for(report)),
        "incomplete": list(report.get("incomplete") or []),
        "runtime_only_exclusions": [
            {"id": item.flow_id, "status": item.status, "detail": item.detail}
            for item in report["results"]
            if item.status == RUNTIME_ONLY_STATUS
        ],
        "flow_results": [_result_dict(item) for item in report["results"]],
        "flow_findings": [_finding_dict(item) for item in report.get("flow_findings") or []],
        "structural_findings": [_finding_dict(item) for item in report.get("structural_findings") or []],
        "totals": report["summary"],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline Aegis nftables analyzer")
    parser.add_argument("--ruleset", default=DEFAULT_RULESET)
    parser.add_argument("--flows", default=DEFAULT_FLOWS)
    parser.add_argument("--json", action="store_true", help="Write the JSON report to stdout")
    parser.add_argument("--json-out", help="Write the JSON report to this path")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code in (0, None):
            return 0
        sys.stderr.write("INPUT ERROR: invalid command-line arguments\n")
        return 3
    try:
        report = analyze_paths(args.ruleset, args.flows)
        if args.json_out:
            _write_json_report(args.json_out, report, args.ruleset, args.flows)
        if args.json:
            sys.stdout.write(report_to_json(report))
        else:
            sys.stdout.write(format_report(report))
        return exit_code_for(report)
    except InputError as exc:
        sys.stderr.write("INPUT ERROR: %s\n" % exc)
        return 3
    except (OSError, UnicodeError, RecursionError) as exc:
        sys.stderr.write("INPUT ERROR: %s\n" % exc)
        return 3
    except Exception as exc:
        sys.stderr.write("ANALYZER ERROR: %s: %s\n" % (type(exc).__name__, exc))
        return 3


def _write_json_report(path, report, ruleset_path, flows_path):
    _refuse_protected_output(path, ruleset_path, flows_path)
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        raise InputError("JSON output directory does not exist: %s" % parent)
    if os.path.lexists(path):
        raise InputError("JSON output path already exists: %s" % path)
    text = report_to_json(report)
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except FileExistsError as exc:
        raise InputError("JSON output path already exists: %s" % path) from exc


def _refuse_protected_output(path, ruleset_path, flows_path):
    protected = [ruleset_path, flows_path] + list(PROTECTED_OUTPUT_PATHS)
    for candidate in protected:
        if _same_underlying_file(path, candidate):
            raise InputError("Refusing to write a JSON report over protected input %s" % candidate)


def _same_underlying_file(left, right):
    try:
        if os.path.exists(left) and os.path.exists(right) and os.path.samefile(left, right):
            return True
    except OSError:
        pass
    try:
        left_resolved = os.path.normcase(os.path.realpath(left))
        right_resolved = os.path.normcase(os.path.realpath(right))
    except OSError:
        return False
    return left_resolved == right_resolved


def _summary(results, flow_findings, structural_findings, incomplete, provisional=False):
    eligible = [item for item in results if item.status != RUNTIME_ONLY_STATUS and not item.reply]
    replies = [item for item in results if item.reply]
    excluded = [item for item in results if item.status == RUNTIME_ONLY_STATUS]
    finding_ids = {}
    for finding in flow_findings:
        finding_ids.setdefault(finding.flow_id, set()).add(finding.kind)

    def matched(item):
        kinds = finding_ids.get(item.flow_id, set())
        return item.status == "decided" and not kinds

    return {
        "eligible_flows": len(eligible),
        "excluded_runtime_only": len(excluded),
        "matched": sum(1 for item in eligible if matched(item)),
        "violations": sum(1 for item in flow_findings if item.kind == "VIOLATION" and not str(item.flow_id).endswith(" reply")),
        "weaknesses": sum(1 for item in flow_findings if item.kind == "WEAKNESS" and not str(item.flow_id).endswith(" reply")),
        "unknowns": sum(1 for item in eligible if item.status == "UNKNOWN"),
        "flow_violations": sum(1 for item in flow_findings if item.kind == "VIOLATION" and not str(item.flow_id).endswith(" reply")),
        "flow_weaknesses": sum(1 for item in flow_findings if item.kind == "WEAKNESS" and not str(item.flow_id).endswith(" reply")),
        "flow_unknowns": sum(1 for item in eligible if item.status == "UNKNOWN"),
        "reply_packets": len(replies),
        "reply_matched": sum(1 for item in replies if matched(item)),
        "reply_violations": sum(1 for item in flow_findings if item.kind == "VIOLATION" and str(item.flow_id).endswith(" reply")),
        "reply_weaknesses": sum(1 for item in flow_findings if item.kind == "WEAKNESS" and str(item.flow_id).endswith(" reply")),
        "reply_unknowns": sum(1 for item in replies if item.status == "UNKNOWN"),
        "provisional_results": sum(1 for item in results if item.provisional),
        "provisional_findings": sum(1 for item in list(flow_findings) + list(structural_findings) if item.provisional),
        "provisional": provisional,
        "structural_violations": sum(1 for item in structural_findings if item.kind == "VIOLATION"),
        "structural_weaknesses": sum(1 for item in structural_findings if item.kind == "WEAKNESS"),
        "structural_unknowns": sum(1 for item in structural_findings if item.kind == "UNKNOWN"),
        "structural_info": sum(1 for item in structural_findings if item.kind == "INFO"),
        "incomplete": len(incomplete),
        "not_analyzed": len(excluded),
    }


def _format_finding(finding):
    prefix = "PROVISIONAL " if finding.provisional else ""
    location = []
    if finding.chain:
        location.append(finding.chain)
    if finding.position is not None:
        location.append("rule %s" % finding.position)
    if finding.comment:
        location.append(finding.comment)
    where = " ".join(location) if location else "-"
    ident = finding.flow_id
    return "%s%s %s [%s] %s: %s" % (
        prefix,
        finding.kind,
        ident,
        finding.provenance,
        where,
        finding.detail,
    )


def _result_dict(item):
    return {
        "id": item.flow_id,
        "status": item.status,
        "verdict": item.verdict,
        "chain": item.chain,
        "comment": item.comment,
        "position": item.position,
        "detail": item.detail,
        "expected_verdict": item.expected_verdict,
        "expected_chain": item.expected_chain,
        "expected_comment": item.expected_comment,
        "provisional": item.provisional,
        "reply": item.reply,
    }


def _finding_dict(item):
    return {
        "kind": item.kind,
        "id": item.flow_id,
        "detail": item.detail,
        "chain": item.chain,
        "comment": item.comment,
        "position": item.position,
        "provenance": item.provenance,
        "provisional": item.provisional,
    }


def _rule_id(chain, comment):
    if not chain:
        return "-"
    return "%s/%s" % (chain, comment or "policy")


if __name__ == "__main__":
    sys.exit(main())
