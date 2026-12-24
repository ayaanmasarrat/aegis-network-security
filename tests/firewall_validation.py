#!/usr/bin/env python3
"""Aegis Day 4 runtime firewall validation engine.

The main process stays in the VM root namespace. Listeners, probes, and
captures run as children through `ip netns exec`. Temporary Python services
are lab probes, not real SSH or TLS servers.
"""

import argparse
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

NS_FW = "aeg-fw"
ALL_NS = ("aeg-fw", "aeg-emp", "aeg-srv", "aeg-gst")
TOKEN = b"AEGIS-DAY4"
PROBE_TIMEOUT = 3
READY_TIMEOUT = 5
STOP_TIMEOUT = 3
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CANONICAL_FLOWS = os.path.join(REPO_ROOT, "tests", "expected_flows.json")
CANONICAL_APPROVED = os.path.join(REPO_ROOT, "firewall", "aegis.approved.txt")
WRAPPER = os.path.join(REPO_ROOT, "tests", "validate-firewall.sh")
CHILDREN = []
CLEANUP = {
    "forwarding_disabled": False,
    "processes_reaped": False,
    "root_ruleset_unchanged": False,
    "final_policy_match": False,
    "errors": [],
}


class InfraError(Exception):
    """Infrastructure, execution, or evidence-collection failure."""


def log(message):
    print(message, flush=True)


def run(cmd, timeout=15, check=True, binary=False):
    try:
        completed = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise InfraError("Command timed out: " + " ".join(cmd)) from exc
    if not binary:
        completed.stdout = completed.stdout.decode("utf-8", "replace")
        completed.stderr = completed.stderr.decode("utf-8", "replace")
    if check and completed.returncode != 0:
        err = completed.stderr or completed.stdout or b""
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        raise InfraError("Command failed (%s): %s" % (completed.returncode, str(err).strip() or " ".join(cmd)))
    return completed


def ns_cmd(namespace, args):
    return ["ip", "netns", "exec", namespace] + args


def read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


def read_text(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def write_text(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def write_bytes(path, data):
    with open(path, "wb") as handle:
        handle.write(data)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def process_starttime(pid):
    try:
        with open("/proc/%s/stat" % pid, "r", encoding="utf-8") as handle:
            data = handle.read()
    except OSError:
        return None
    rest = data[data.rfind(")") + 2:].split()
    if len(rest) < 20:
        return None
    return rest[19]


def record_child(proc):
    starttime = process_starttime(proc.pid)
    proc._aegis_starttime = starttime
    CHILDREN.append(proc)
    identity_file = os.environ.get("AEGIS_IDENTITY_FILE")
    if identity_file and starttime:
        with open(identity_file, "a", encoding="utf-8") as handle:
            handle.write("%s %s\n" % (proc.pid, starttime))
    return proc


def forget_child(proc):
    if proc in CHILDREN:
        CHILDREN.remove(proc)
    identity_file = os.environ.get("AEGIS_IDENTITY_FILE")
    starttime = getattr(proc, "_aegis_starttime", None)
    if not identity_file or not starttime or not os.path.exists(identity_file):
        return
    kept = []
    with open(identity_file, "r", encoding="utf-8") as handle:
        for line in handle:
            parts = line.split()
            if len(parts) == 2 and parts[0] == str(proc.pid) and parts[1] == starttime:
                continue
            kept.append(line)
    with open(identity_file, "w", encoding="utf-8") as handle:
        handle.writelines(kept)


def start_child(cmd, stdout=None, stderr=None):
    proc = subprocess.Popen(cmd, stdout=stdout or subprocess.PIPE, stderr=stderr or subprocess.PIPE)
    return record_child(proc)


def owned_alive(proc):
    if proc.poll() is not None:
        return False
    starttime = getattr(proc, "_aegis_starttime", None)
    current = process_starttime(proc.pid)
    return bool(starttime and current == starttime)


def stop_child(proc):
    if proc.poll() is None and owned_alive(proc):
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            if owned_alive(proc):
                proc.kill()
                proc.wait(timeout=STOP_TIMEOUT)
    elif proc.poll() is None:
        proc.wait(timeout=STOP_TIMEOUT)
    forget_child(proc)


def reap_children():
    errors = []
    for proc in list(CHILDREN):
        try:
            stop_child(proc)
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))
    leftover = []
    for namespace in ALL_NS:
        completed = run(["ip", "netns", "pids", namespace], check=False)
        if completed.returncode != 0:
            errors.append("Could not inspect processes in %s" % namespace)
            continue
        pids = completed.stdout.split()
        if pids:
            leftover.append("%s:%s" % (namespace, ",".join(pids)))
    CLEANUP["processes_reaped"] = not leftover and not errors
    if leftover:
        errors.append("Remaining namespace processes: " + "; ".join(leftover))
    CLEANUP["errors"].extend(errors)
    return not errors


def require_fw_identity():
    expected = os.environ.get("AEGIS_FW_IDENTITY", "")
    current = run(ns_cmd(NS_FW, ["readlink", "/proc/self/ns/net"])).stdout.strip()
    if not expected:
        raise InfraError("Firewall namespace identity is not available.")
    if current != expected:
        raise InfraError("aeg-fw identity changed; refusing to change forwarding or connection tracking.")


def disable_forwarding():
    require_fw_identity()
    run(ns_cmd(NS_FW, ["sysctl", "-w", "net.ipv4.ip_forward=0"]))
    ipv6 = run(ns_cmd(NS_FW, ["sysctl", "-n", "net.ipv6.conf.all.forwarding"]), check=False)
    if ipv6.returncode == 0:
        run(ns_cmd(NS_FW, ["sysctl", "-w", "net.ipv6.conf.all.forwarding=0"]))
    value = run(ns_cmd(NS_FW, ["sysctl", "-n", "net.ipv4.ip_forward"])).stdout.strip()
    CLEANUP["forwarding_disabled"] = value == "0"
    if value != "0":
        raise InfraError("IPv4 forwarding in aeg-fw is still %s after cleanup." % value)


def enable_forwarding():
    require_fw_identity()
    run(ns_cmd(NS_FW, ["sysctl", "-w", "net.ipv4.ip_forward=1"]))
    value = run(ns_cmd(NS_FW, ["sysctl", "-n", "net.ipv4.ip_forward"])).stdout.strip()
    if value != "1":
        raise InfraError("Could not enable IPv4 forwarding in aeg-fw.")


def require_forwarding_enabled():
    value = run(ns_cmd(NS_FW, ["sysctl", "-n", "net.ipv4.ip_forward"])).stdout.strip()
    if value != "1":
        raise InfraError("IPv4 forwarding is not enabled in aeg-fw during an inter-zone test.")


def flush_conntrack():
    require_fw_identity()
    run(ns_cmd(NS_FW, ["conntrack", "-F"]))


def fw_stateless_bytes():
    completed = run(ns_cmd(NS_FW, ["nft", "-s", "list", "ruleset"]), binary=True)
    return completed.stdout


def host_stateless_bytes():
    completed = run(["nft", "-s", "list", "ruleset"], binary=True)
    return completed.stdout


def compare_approved_snapshot(approved_path):
    current = fw_stateless_bytes()
    approved = read_bytes(approved_path)
    return current == approved, current, approved


def load_counters():
    raw = run(ns_cmd(NS_FW, ["nft", "-j", "list", "ruleset"])).stdout
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise InfraError("nftables JSON could not be parsed.") from exc
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        raise InfraError("nftables JSON has an unexpected structure.")
    counters = {}
    for item in data["nftables"]:
        rule = item.get("rule") if isinstance(item, dict) else None
        if not isinstance(rule, dict):
            continue
        comment = rule.get("comment")
        if not comment:
            for expr in rule.get("expr", []):
                if isinstance(expr, dict) and "comment" in expr:
                    comment = expr["comment"]
                    break
        if not comment:
            continue
        packets = None
        for expr in rule.get("expr", []):
            if isinstance(expr, dict) and isinstance(expr.get("counter"), dict):
                packets = expr["counter"].get("packets")
                break
        if packets is None:
            continue
        key = (rule.get("chain"), comment)
        if key in counters:
            raise InfraError("Duplicate counter for chain %s comment %s." % key)
        if not isinstance(packets, int):
            raise InfraError("Malformed counter for chain %s comment %s." % key)
        counters[key] = packets
    return counters


def counter_value(counters, spec):
    key = (spec["chain"], spec["comment"])
    if key not in counters:
        raise InfraError("Missing counter for chain %s comment %s." % key)
    return counters[key]


def measure(specs):
    counters = load_counters()
    values = {}
    for name, spec in specs.items():
        values[name] = counter_value(counters, spec)
    return values


def delta_record(before, after, name):
    if after[name] < before[name]:
        raise InfraError("Counter decreased during a test.")
    return {"before": before[name], "after": after[name], "delta": after[name] - before[name]}


def wait_ready(path, proc, label):
    deadline = time.time() + READY_TIMEOUT
    while time.time() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else b""
            if isinstance(err, bytes):
                err = err.decode("utf-8", "replace")
            raise InfraError("%s exited before becoming ready: %s" % (label, err.strip()))
        if os.path.exists(path) and read_text(path).strip() == "ready":
            return
        time.sleep(0.1)
    raise InfraError("%s did not become ready." % label)


def start_tcp_listener(namespace, port, ready_path):
    if os.path.exists(ready_path):
        os.remove(ready_path)
    proc = start_child(ns_cmd(namespace, [
        sys.executable, os.path.abspath(__file__),
        "--mode", "tcp-listen", "--port", str(port), "--ready-file", ready_path,
    ]))
    wait_ready(ready_path, proc, "TCP listener in %s port %s" % (namespace, port))
    local = tcp_probe(namespace, "127.0.0.1", port)
    if local.get("outcome") != "connected" or local.get("response") != TOKEN.decode("ascii"):
        stop_child(proc)
        raise InfraError("TCP listener in %s port %s was not locally reachable." % (namespace, port))
    return proc


def start_udp_listener(namespace, port, ready_path):
    if os.path.exists(ready_path):
        os.remove(ready_path)
    proc = start_child(ns_cmd(namespace, [
        sys.executable, os.path.abspath(__file__),
        "--mode", "udp-listen", "--port", str(port), "--ready-file", ready_path,
    ]))
    wait_ready(ready_path, proc, "UDP listener in %s port %s" % (namespace, port))
    local = udp_probe(namespace, "127.0.0.1", port)
    if local.get("outcome") != "reply":
        stop_child(proc)
        raise InfraError("UDP listener in %s port %s was not locally reachable." % (namespace, port))
    return proc


def start_capture(interface, pcap_path, log_path, packet_filter):
    log_handle = open(log_path, "wb")
    cmd = ns_cmd(NS_FW, ["tcpdump", "--immediate-mode", "-i", interface, "-U", "-n", "-w", pcap_path])
    cmd.extend(packet_filter)
    proc = start_child(cmd, stdout=subprocess.DEVNULL, stderr=log_handle)
    proc._aegis_log = log_handle
    proc._aegis_log_path = log_path
    proc._aegis_pcap = pcap_path
    deadline = time.time() + READY_TIMEOUT
    while time.time() < deadline:
        if proc.poll() is not None:
            raise InfraError("tcpdump on %s exited before becoming ready." % interface)
        text = read_bytes(log_path).decode("utf-8", "replace") if os.path.exists(log_path) else ""
        if "listening on" in text.lower():
            proc._aegis_ready = True
            return proc
        time.sleep(0.1)
    raise InfraError("tcpdump on %s did not become ready." % interface)


def parse_capture_log(text):
    stats = {"captured": None, "received": None, "dropped_by_kernel": None}
    for line in text.splitlines():
        lower = line.lower()
        parts = line.split()
        if "packets captured" in lower and parts:
            stats["captured"] = int(parts[0])
        elif "packets received by filter" in lower and parts:
            stats["received"] = int(parts[0])
        elif "packets dropped by kernel" in lower and parts:
            stats["dropped_by_kernel"] = int(parts[0])
    return stats


def finish_capture(proc):
    stop_child(proc)
    handle = getattr(proc, "_aegis_log", None)
    if handle:
        handle.close()
    log_text = ""
    if os.path.exists(proc._aegis_log_path):
        log_text = read_bytes(proc._aegis_log_path).decode("utf-8", "replace")
    stats = parse_capture_log(log_text)
    read = run(["tcpdump", "-n", "-r", proc._aegis_pcap], check=False, timeout=10)
    packets = [line for line in read.stdout.splitlines() if line.strip()]
    valid = (
        getattr(proc, "_aegis_ready", False)
        and proc.returncode in (0, -signal.SIGTERM, 128 + signal.SIGTERM)
        and read.returncode == 0
        and stats["dropped_by_kernel"] == 0
        and os.path.exists(proc._aegis_pcap)
    )
    return {
        "ready": getattr(proc, "_aegis_ready", False),
        "exit_status": proc.returncode,
        "read_status": read.returncode,
        "kernel_drops": stats["dropped_by_kernel"],
        "packets_captured": stats["captured"],
        "matching_packets": len(packets),
        "observed": len(packets) > 0,
        "valid": valid,
        "lines": packets[:20],
    }


def capture_filter_for(flow):
    capture = flow.get("capture")
    src = flow.get("source", {}).get("address")
    dst = flow.get("destination", {}).get("address")
    if capture == "allow-443":
        return ["tcp", "port", "443", "and", "host", src, "and", "host", dst]
    if capture == "deny-22":
        return ["tcp", "port", "22", "and", "host", src, "and", "host", dst]
    if capture in ("spoof-foreign", "spoof-unused"):
        return ["icmp", "and", "src", "host", flow["spoof_address"], "and", "dst", "host", dst]
    return None


def tcp_probe(namespace, host, port, source_port=None):
    cmd = ns_cmd(namespace, [
        sys.executable, os.path.abspath(__file__),
        "--mode", "tcp-probe", "--host", host, "--port", str(port),
        "--timeout", str(PROBE_TIMEOUT),
    ])
    if source_port:
        cmd.extend(["--source-port", str(source_port)])
    completed = run(cmd, timeout=PROBE_TIMEOUT + 3, check=False)
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise InfraError("TCP probe returned malformed output.") from exc


def udp_probe(namespace, host, port):
    completed = run(ns_cmd(namespace, [
        sys.executable, os.path.abspath(__file__),
        "--mode", "udp-probe", "--host", host, "--port", str(port),
        "--timeout", str(PROBE_TIMEOUT),
    ]), timeout=PROBE_TIMEOUT + 3, check=False)
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise InfraError("UDP probe returned malformed output.") from exc


def ping_probe(namespace, dest, ipv6=False, source=None):
    cmd = ["ping", "-c", "2", "-W", "1"]
    if ipv6:
        cmd.append("-6")
    if source:
        cmd.extend(["-I", source])
    cmd.append(dest)
    completed = run(ns_cmd(namespace, cmd), timeout=8, check=False)
    output = (completed.stdout or "") + (completed.stderr or "")
    received = completed.returncode == 0 and "0 received" not in output and "received" in output
    blocked = completed.returncode == 1 and "0 received" in output
    error = not received and not blocked
    return {
        "returncode": completed.returncode,
        "output": output,
        "received": received,
        "blocked": blocked,
        "error": error,
    }


def ipv6_link_local(namespace, interface):
    completed = run(ns_cmd(namespace, ["ip", "-6", "-o", "addr", "show", "dev", interface]), check=False)
    if completed.returncode != 0:
        raise InfraError("IPv6 inspection failed in %s on %s." % (namespace, interface))
    for line in completed.stdout.splitlines():
        parts = line.split()
        if "inet6" in parts:
            addr = parts[parts.index("inet6") + 1].split("/")[0]
            if addr.startswith("fe80:"):
                return addr
    return None


def result(flow, status, observed, evidence):
    return {
        "id": flow["id"],
        "expected": flow.get("expected"),
        "observed": observed,
        "status": status,
        "optional": bool(flow.get("optional")),
        "evidence": evidence,
    }


def run_snapshot(flow, approved_path):
    identical, current, approved = compare_approved_snapshot(approved_path)
    if flow["id"] == "policy-snapshot-match-final":
        CLEANUP["final_policy_match"] = identical
    return result(flow, "PASS" if identical else "FAIL", "identical" if identical else "differs", {
        "approved_sha256": sha256_bytes(approved),
        "installed_sha256": sha256_bytes(current),
        "exact_byte_compare": True,
    })


def start_flow_captures(flow, evidence_dir):
    packet_filter = capture_filter_for(flow)
    if not packet_filter:
        return []
    captures = []
    interfaces = ["fw-emp"]
    if flow.get("firewall_interfaces", {}).get("out"):
        interfaces.append(flow["firewall_interfaces"]["out"])
    for interface in interfaces:
        prefix = "%s-%s" % (flow["id"], interface)
        captures.append(start_capture(
            interface,
            os.path.join(evidence_dir, prefix + ".pcap"),
            os.path.join(evidence_dir, prefix + ".tcpdump.log"),
            packet_filter,
        ))
    return captures


def finish_flow_captures(flow, captures, evidence_dir):
    if not captures:
        return None
    report = {}
    valid = True
    for proc in captures:
        stats = finish_capture(proc)
        report[proc.args[proc.args.index("-i") + 1] if "-i" in proc.args else "iface"] = stats
        if not stats["valid"]:
            valid = False
    write_text(os.path.join(evidence_dir, flow["id"] + "-capture-stats.json"), json.dumps(report, indent=2) + "\n")
    report["valid"] = valid
    return report


def apply_capture_gate(flow, item, capture_report):
    if not capture_report:
        return item
    item["evidence"]["capture"] = capture_report
    if item["status"] == "FAIL":
        return item
    if not capture_report.get("valid"):
        return result(flow, "ERROR", "invalid-capture", item["evidence"])
    inbound = None
    outbound = None
    for name, stats in capture_report.items():
        if name in ("valid",):
            continue
        if name == flow.get("firewall_interfaces", {}).get("in") or name == "fw-emp":
            inbound = stats.get("observed")
        if name == flow.get("firewall_interfaces", {}).get("out"):
            outbound = stats.get("observed")
    if inbound is False:
        return result(flow, "ERROR", "probe-not-observed", item["evidence"])
    if flow.get("expected") == "allow" and outbound is False:
        return result(flow, "FAIL", "not-forwarded", item["evidence"])
    if flow.get("expected") == "deny" and outbound is True:
        return result(flow, "FAIL", "forwarded", item["evidence"])
    return item


def run_tcp(flow, evidence_dir):
    dest_ns = flow["destination"]["namespace"]
    src_ns = flow["source"]["namespace"]
    port = flow["port"]
    ready = os.path.join(evidence_dir, flow["id"] + ".ready")
    listener = start_tcp_listener(dest_ns, port, ready)
    captures = []
    try:
        if flow.get("requires_forwarding"):
            require_forwarding_enabled()
        captures = start_flow_captures(flow, evidence_dir)
        specs = {"main": flow["counter"]}
        if flow.get("established_counter"):
            specs["established"] = flow["established_counter"]
        before = measure(specs)
        probe = tcp_probe(src_ns, flow["destination"]["address"], port, flow.get("source_port"))
        after = measure(specs)
        evidence = {
            "probe": probe,
            "counter": delta_record(before, after, "main"),
            "listener_local_check": True,
        }
        if "established" in specs:
            evidence["established"] = delta_record(before, after, "established")
        outcome = probe.get("outcome")
        established = outcome in ("connected", "response_timeout")
        if flow["expected"] == "allow":
            ok = outcome == "connected" and probe.get("response") == TOKEN.decode("ascii")
            if flow.get("established_counter") and evidence["established"]["delta"] <= 0:
                ok = False
            if ok and evidence["counter"]["delta"] > 0:
                item = result(flow, "PASS", "allow", evidence)
            elif established and evidence["counter"]["delta"] <= 0:
                item = result(flow, "ERROR", "allow-without-counter", evidence)
            else:
                item = result(flow, "FAIL", outcome, evidence)
        elif established:
            item = result(flow, "FAIL", "allow", evidence)
        elif outcome == "refused":
            item = result(flow, "FAIL", "refused", evidence)
        elif outcome != "connect_timeout":
            item = result(flow, "ERROR", outcome, evidence)
        elif evidence["counter"]["delta"] <= 0:
            item = result(flow, "ERROR", "timeout-without-counter", evidence)
        else:
            item = result(flow, "PASS", "deny", evidence)
        capture_report = finish_flow_captures(flow, captures, evidence_dir)
        captures = []
        return apply_capture_gate(flow, item, capture_report)
    finally:
        for cap in captures:
            finish_capture(cap)
        stop_child(listener)


def run_udp(flow, evidence_dir):
    ready = os.path.join(evidence_dir, flow["id"] + ".ready")
    listener = start_udp_listener(flow["destination"]["namespace"], flow["port"], ready)
    try:
        if flow.get("requires_forwarding"):
            require_forwarding_enabled()
        before = measure({"main": flow["counter"]})
        probe = udp_probe(flow["source"]["namespace"], flow["destination"]["address"], flow["port"])
        after = measure({"main": flow["counter"]})
        evidence = {"probe": probe, "counter": delta_record(before, after, "main"), "listener_local_check": True}
        if probe.get("outcome") == "reply":
            return result(flow, "FAIL", "allow", evidence)
        if probe.get("outcome") != "timeout":
            return result(flow, "ERROR", probe.get("outcome"), evidence)
        if evidence["counter"]["delta"] <= 0:
            return result(flow, "ERROR", "timeout-without-counter", evidence)
        return result(flow, "PASS", "deny", evidence)
    finally:
        stop_child(listener)


def run_ping(flow):
    if flow.get("requires_forwarding"):
        require_forwarding_enabled()
    before = measure({"main": flow["counter"]})
    probe = ping_probe(flow["source"]["namespace"], flow["destination"]["address"])
    after = measure({"main": flow["counter"]})
    evidence = {"probe": probe, "counter": delta_record(before, after, "main")}
    if probe["error"]:
        return result(flow, "ERROR", "ping-error", evidence)
    if flow["expected"] == "allow":
        if probe["received"] and evidence["counter"]["delta"] > 0:
            return result(flow, "PASS", "allow", evidence)
        if probe["received"]:
            return result(flow, "ERROR", "allow-without-counter", evidence)
        return result(flow, "FAIL", "deny", evidence)
    if probe["received"]:
        return result(flow, "FAIL", "allow", evidence)
    if evidence["counter"]["delta"] <= 0:
        return result(flow, "ERROR", "loss-without-counter", evidence)
    return result(flow, "PASS", "deny", evidence)


def run_spoof(flow, evidence_dir):
    captures = []
    try:
        if flow.get("requires_forwarding"):
            require_forwarding_enabled()
        captures = start_flow_captures(flow, evidence_dir)
        specs = {
            "spoof": flow["counter"],
            "fwd_default": {"chain": "forward", "comment": "fwd-default-drop"},
            "input_default": {"chain": "input", "comment": "input-default-drop"},
        }
        before = measure(specs)
        completed = run(ns_cmd(flow["source"]["namespace"], [
            sys.executable, os.path.abspath(__file__),
            "--mode", "spoof-probe",
            "--spoof-address", flow["spoof_address"],
            "--host", flow["destination"]["address"],
        ]), timeout=8, check=False)
        try:
            probe = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise InfraError("Spoof probe returned malformed output.") from exc
        after = measure(specs)
        evidence = {
            "probe": probe,
            "spoof_counter": delta_record(before, after, "spoof"),
            "later_forward_drop": delta_record(before, after, "fwd_default"),
            "later_input_drop": delta_record(before, after, "input_default"),
        }
        capture_report = finish_flow_captures(flow, captures, evidence_dir)
        captures = []
        evidence["capture"] = capture_report
        if not capture_report or not capture_report.get("valid"):
            return result(flow, "ERROR", "invalid-capture", evidence)
        inbound = capture_report.get("fw-emp", {}).get("observed")
        outbound = capture_report.get("fw-srv", {}).get("observed")
        if not inbound:
            return result(flow, "ERROR", "probe-not-observed", evidence)
        if evidence["spoof_counter"]["delta"] <= 0:
            return result(flow, "FAIL", "wrong-rule", evidence)
        if outbound:
            return result(flow, "FAIL", "forwarded", evidence)
        return result(flow, "PASS", "deny", evidence)
    finally:
        for cap in captures:
            finish_capture(cap)


def run_ipv6_input(flow):
    try:
        src_ll = ipv6_link_local(flow["source"]["namespace"], "eth0")
        dst_ll = ipv6_link_local(NS_FW, "fw-emp")
    except InfraError as exc:
        return result(flow, "ERROR", "inspection-failure", {"error": str(exc), "method": "packet-probe"})
    if not src_ll or not dst_ll:
        if flow.get("optional") and flow.get("unsupported_skip_allowed"):
            return result(flow, "SKIP", "unsupported", {
                "reason": "IPv6 link-local addresses were not present after successful inspection.",
                "method": "packet-probe",
            })
        return result(flow, "ERROR", "ipv6-unavailable", {"method": "packet-probe"})
    dest = dst_ll + "%eth0"
    before = measure({"main": flow["counter"]})
    probe = ping_probe(flow["source"]["namespace"], dest, ipv6=True, source="eth0")
    after = measure({"main": flow["counter"]})
    evidence = {
        "method": "runtime-enforcement",
        "source_link_local": src_ll,
        "destination_link_local": dst_ll,
        "probe": probe,
        "counter": delta_record(before, after, "main"),
    }
    if probe["error"]:
        return result(flow, "ERROR", "ping-error", evidence)
    if probe["received"]:
        return result(flow, "FAIL", "allow", evidence)
    if evidence["counter"]["delta"] <= 0:
        return result(flow, "ERROR", "loss-without-counter", evidence)
    return result(flow, "PASS", "deny", evidence)


def run_ipv6_forward(flow):
    states = {}
    for namespace in ALL_NS:
        completed = run(ns_cmd(namespace, ["sysctl", "-n", "net.ipv6.conf.all.forwarding"]), check=False)
        if completed.returncode != 0:
            err = (completed.stderr or "").lower()
            if "cannot stat" in err or "no such file" in err or "unknown key" in err:
                states[namespace] = "absent"
                continue
            return result(flow, "ERROR", "inspection-failure", {
                "method": "configuration-inspection",
                "namespace": namespace,
                "stderr": completed.stderr,
            })
        states[namespace] = completed.stdout.strip()
        if states[namespace] != "0":
            return result(flow, "FAIL", states[namespace], {"method": "configuration-inspection", "states": states})
    return result(flow, "PASS", "disabled", {"method": "configuration-inspection", "states": states})


def run_flow(flow, evidence_dir, approved_path):
    kind = flow["kind"]
    if kind == "snapshot":
        return run_snapshot(flow, approved_path)
    if kind == "tcp":
        return run_tcp(flow, evidence_dir)
    if kind == "udp":
        return run_udp(flow, evidence_dir)
    if kind == "ping":
        return run_ping(flow)
    if kind == "spoof":
        return run_spoof(flow, evidence_dir)
    if kind == "ipv6-input":
        return run_ipv6_input(flow)
    if kind == "ipv6-forward":
        return run_ipv6_forward(flow)
    raise InfraError("Unknown flow kind: %s" % kind)


def kernel_versions():
    return {"uname": run(["uname", "-a"]).stdout.strip(), "nft": run(["nft", "--version"]).stdout.strip()}


def write_report(evidence_dir, report):
    write_text(os.path.join(evidence_dir, "results.json"), json.dumps(report, indent=2) + "\n")
    lines = [
        "Aegis Day 4 validation summary",
        "Timestamp: %s" % report["timestamp"],
        "Approved policy SHA-256: %s" % report["approved_policy_sha256"],
        "Kernel: %s" % report.get("versions", {}).get("uname", "not collected"),
        "nftables: %s" % report.get("versions", {}).get("nft", "not collected"),
        "",
    ]
    counts = {"PASS": 0, "FAIL": 0, "ERROR": 0, "SKIP": 0}
    for item in report["tests"]:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
        method = item.get("evidence", {}).get("method")
        suffix = " method=%s" % method if method else ""
        lines.append("%s  %s  expected=%s observed=%s%s" % (
            item["status"], item["id"], item["expected"], item["observed"], suffix,
        ))
    lines.extend([
        "",
        "PASS=%s FAIL=%s ERROR=%s SKIP=%s" % (counts["PASS"], counts["FAIL"], counts["ERROR"], counts["SKIP"]),
        "Cleanup forwarding disabled: %s" % report["cleanup"]["forwarding_disabled"],
        "Cleanup processes reaped: %s" % report["cleanup"]["processes_reaped"],
        "Final policy comparison: %s" % report["cleanup"]["final_policy_match"],
        "VM root firewall comparison: %s" % report["cleanup"]["root_ruleset_unchanged"],
        "Overall: %s" % report["overall"],
    ])
    summary = "\n".join(lines) + "\n"
    write_text(os.path.join(evidence_dir, "summary.txt"), summary)
    print(summary, end="")


def handle_signal(signum, _frame):
    CLEANUP["errors"].append("Received signal %s" % signum)
    raise SystemExit(130)


def run_independent_preflight():
    completed = run(["bash", WRAPPER, "--preflight-only"], timeout=60, check=False)
    if completed.returncode != 0:
        raise InfraError("Independent preflight failed: %s" % ((completed.stderr or completed.stdout).strip()))


def load_fw_identity_from_state():
    state_file = "/run/aegis/lab.state"
    if not os.path.exists(state_file):
        raise InfraError("Aegis ownership record is missing.")
    for line in read_text(state_file).splitlines():
        if line.startswith("aeg-fw="):
            os.environ["AEGIS_FW_IDENTITY"] = line.split("=", 1)[1]
            return
    raise InfraError("Aegis ownership record is missing aeg-fw identity.")


def prepare_evidence_dir(path):
    if os.environ.get("AEGIS_WRAPPER_ACTIVE") == "1":
        if not os.path.isdir(path):
            raise InfraError("Wrapper evidence directory is missing: %s" % path)
        os.chmod(path, 0o700)
        return
    if os.path.exists(path):
        if os.listdir(path):
            raise InfraError("Evidence directory is not empty: %s" % path)
    else:
        os.mkdir(path, 0o700)
    os.chmod(path, 0o700)


def essential_success(tests):
    if not tests:
        return False
    for item in tests:
        if item["status"] == "PASS":
            continue
        if item["status"] == "SKIP" and item.get("optional"):
            continue
        return False
    return True


def ignore_cleanup_signals():
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)


def run_suite(args):
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, handle_signal)

    os.environ.pop("AEGIS_FW_IDENTITY", None)

    if os.path.abspath(args.flows) != CANONICAL_FLOWS or os.path.abspath(args.approved) != CANONICAL_APPROVED:
        sys.stderr.write("ERROR: suite mode accepts only the canonical flow and approved-snapshot paths.\n")
        return 2

    evidence_dir = args.evidence_dir
    prepare_evidence_dir(evidence_dir)
    flows = json.loads(read_text(CANONICAL_FLOWS))["flows"]
    approved_bytes = read_bytes(CANONICAL_APPROVED)
    report = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "versions": {},
        "approved_policy_sha256": sha256_bytes(approved_bytes),
        "tests": [],
        "cleanup": CLEANUP,
        "limitations": [
            "Temporary Python listeners are lab probes, not real SSH or TLS servers.",
            "A missing response alone is not treated as drop evidence.",
            "Live-connection anti-spoofing was not implemented.",
            "IPv6 forwarding is inspected as configuration and is not enabled to exercise a forwarding rule.",
            "Packet captures are filtered and can still miss packets if the kernel drops capture packets.",
        ],
    }
    overall_error = False
    exit_code = 1
    root_before = None
    prerequisite_failed = False
    snapshot_ok = False
    try:
        run_independent_preflight()
        load_fw_identity_from_state()
        report["versions"] = kernel_versions()
        root_before = host_stateless_bytes()
        write_bytes(os.path.join(evidence_dir, "root-ruleset-before.txt"), root_before)
        identical, current, _approved = compare_approved_snapshot(CANONICAL_APPROVED)
        write_bytes(os.path.join(evidence_dir, "fw-ruleset-before.txt"), current)
        nft_json = run(ns_cmd(NS_FW, ["nft", "-j", "list", "ruleset"]), binary=True).stdout
        json_path = os.path.join(evidence_dir, "nftables-ruleset.json")
        write_bytes(json_path, nft_json)
        os.chmod(json_path, 0o444)
        load_counters()
        if not identical:
            raise InfraError("Installed aeg-fw ruleset does not match the approved snapshot.")
        snapshot_ok = True
        forwarding_value = run(ns_cmd(NS_FW, ["sysctl", "-n", "net.ipv4.ip_forward"])).stdout.strip()
        if forwarding_value != "0":
            raise InfraError("IPv4 forwarding must be disabled before connection tracking is cleared.")
        flush_conntrack()
        forwarding_enabled = False
        for flow in flows:
            log("TEST: %s" % flow["id"])
            try:
                if prerequisite_failed and flow["kind"] != "snapshot":
                    item = result(flow, "ERROR", "prerequisite-failed", {
                        "error": "A required positive control or prerequisite check failed.",
                    })
                else:
                    if flow.get("requires_forwarding") and not snapshot_ok:
                        raise InfraError("Traffic tests require a successful approved-snapshot comparison.")
                    if flow.get("requires_forwarding") and not forwarding_enabled:
                        enable_forwarding()
                        forwarding_enabled = True
                    item = run_flow(flow, evidence_dir, CANONICAL_APPROVED)
                    if flow.get("positive_control") and item["status"] != "PASS":
                        prerequisite_failed = True
                    if flow["kind"] == "snapshot" and item["status"] != "PASS":
                        snapshot_ok = False
                        prerequisite_failed = True
            except InfraError as exc:
                item = result(flow, "ERROR", "infrastructure", {"error": str(exc)})
                if flow.get("positive_control") or flow["kind"] == "snapshot":
                    prerequisite_failed = True
            report["tests"].append(item)
            log("%s: %s" % (item["status"], flow["id"]))
            if item["status"] == "ERROR":
                overall_error = True
        write_bytes(os.path.join(evidence_dir, "fw-ruleset-after.txt"), fw_stateless_bytes())
    except InfraError as exc:
        overall_error = True
        report["engine_error"] = str(exc)
        log("ERROR: %s" % exc)
    except SystemExit:
        overall_error = True
        report["engine_error"] = "Validation interrupted."
        raise
    finally:
        ignore_cleanup_signals()
        try:
            disable_forwarding()
        except Exception as exc:  # noqa: BLE001
            CLEANUP["errors"].append(str(exc))
            CLEANUP["forwarding_disabled"] = False
        reap_children()
        try:
            if root_before is not None:
                root_after = host_stateless_bytes()
                write_bytes(os.path.join(evidence_dir, "root-ruleset-after.txt"), root_after)
                CLEANUP["root_ruleset_unchanged"] = root_after == root_before
                if not CLEANUP["root_ruleset_unchanged"]:
                    CLEANUP["errors"].append("VM root nftables ruleset changed during validation.")
            else:
                CLEANUP["errors"].append("VM root ruleset was not captured.")
        except Exception as exc:  # noqa: BLE001
            CLEANUP["errors"].append("VM root ruleset comparison failed: %s" % exc)
            CLEANUP["root_ruleset_unchanged"] = False
        if not CLEANUP["final_policy_match"]:
            try:
                identical, _current, _approved = compare_approved_snapshot(CANONICAL_APPROVED)
                CLEANUP["final_policy_match"] = identical
            except Exception as exc:  # noqa: BLE001
                CLEANUP["errors"].append("Final policy comparison failed: %s" % exc)
        cleanup_ok = (
            CLEANUP["forwarding_disabled"]
            and CLEANUP["processes_reaped"]
            and CLEANUP["root_ruleset_unchanged"]
            and CLEANUP["final_policy_match"]
            and not CLEANUP["errors"]
        )
        report["cleanup"] = dict(CLEANUP)
        report["overall"] = "PASS" if (
            essential_success(report["tests"]) and not overall_error and cleanup_ok
        ) else "FAIL"
        write_report(evidence_dir, report)
        exit_code = 0 if report["overall"] == "PASS" else 1
    return exit_code


def mode_tcp_listen(args):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", args.port))
    server.listen(5)
    server.settimeout(1)
    write_text(args.ready_file, "ready\n")
    while True:
        try:
            conn, _addr = server.accept()
        except socket.timeout:
            continue
        with conn:
            conn.settimeout(PROBE_TIMEOUT)
            try:
                conn.recv(1024)
                conn.sendall(TOKEN)
            except OSError:
                pass


def mode_udp_listen(args):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("0.0.0.0", args.port))
    server.settimeout(1)
    write_text(args.ready_file, "ready\n")
    while True:
        try:
            data, addr = server.recvfrom(1024)
        except socket.timeout:
            continue
        server.sendto(TOKEN + data, addr)


def mode_tcp_probe(args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(args.timeout)
    connected = False
    outcome = {"outcome": "error"}
    try:
        if args.source_port:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", args.source_port))
        sock.connect((args.host, args.port))
        connected = True
        sock.sendall(TOKEN)
        response = sock.recv(1024)
        if not response:
            outcome = {"outcome": "response_timeout", "connected": True}
        else:
            outcome = {"outcome": "connected", "connected": True, "response": response.decode("ascii", "replace")}
    except socket.timeout:
        outcome = {"outcome": "response_timeout" if connected else "connect_timeout", "connected": connected}
    except ConnectionRefusedError:
        outcome = {"outcome": "refused", "connected": False}
    except OSError as exc:
        if connected:
            outcome = {"outcome": "response_timeout", "connected": True, "error": str(exc)}
        elif getattr(exc, "errno", None) in (110, 11) or "timed out" in str(exc).lower():
            outcome = {"outcome": "connect_timeout", "connected": False}
        else:
            outcome = {"outcome": "error", "connected": False, "error": str(exc)}
    finally:
        sock.close()
    print(json.dumps(outcome))
    return 0


def mode_udp_probe(args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(args.timeout)
    outcome = {"outcome": "error"}
    try:
        sock.sendto(TOKEN, (args.host, args.port))
        data, _addr = sock.recvfrom(1024)
        outcome = {"outcome": "reply", "response": data.decode("ascii", "replace")}
    except socket.timeout:
        outcome = {"outcome": "timeout"}
    except OSError as exc:
        outcome = {"outcome": "error", "error": str(exc)}
    finally:
        sock.close()
    print(json.dumps(outcome))
    return 0


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def mode_spoof_probe(args):
    payload = b"AEGISSPOOF"
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0xA401, 1) + payload
    icmp = struct.pack("!BBHHH", 8, 0, checksum(icmp), 0xA401, 1) + payload
    src = socket.inet_aton(args.spoof_address)
    dst = socket.inet_aton(args.host)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0, 0, 64, socket.IPPROTO_ICMP, 0, src, dst)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0, 0, 64, socket.IPPROTO_ICMP, checksum(header), src, dst)
    packet = header + icmp
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    try:
        sock.sendto(packet, (args.host, 0))
        sock.sendto(packet, (args.host, 0))
    finally:
        sock.close()
    print(json.dumps({"sent": True, "spoof_address": args.spoof_address}))
    return 0


def parse_args():
    parser = argparse.ArgumentParser(description="Aegis Day 4 firewall validation")
    parser.add_argument("--mode", default="suite",
                        choices=("suite", "tcp-listen", "udp-listen", "tcp-probe", "udp-probe", "spoof-probe"))
    parser.add_argument("--flows")
    parser.add_argument("--approved")
    parser.add_argument("--evidence-dir")
    parser.add_argument("--port", type=int)
    parser.add_argument("--host")
    parser.add_argument("--timeout", type=float, default=PROBE_TIMEOUT)
    parser.add_argument("--source-port", type=int)
    parser.add_argument("--ready-file")
    parser.add_argument("--spoof-address")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.mode == "tcp-listen":
        mode_tcp_listen(args)
        return 0
    if args.mode == "udp-listen":
        mode_udp_listen(args)
        return 0
    if args.mode == "tcp-probe":
        return mode_tcp_probe(args)
    if args.mode == "udp-probe":
        return mode_udp_probe(args)
    if args.mode == "spoof-probe":
        return mode_spoof_probe(args)
    if not args.flows or not args.approved or not args.evidence_dir:
        sys.stderr.write("ERROR: suite mode requires --flows, --approved, and --evidence-dir.\n")
        return 2
    return run_suite(args)


if __name__ == "__main__":
    sys.exit(main())
