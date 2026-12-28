"""Command-line interface for PortAudit (pau)."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

from . import __version__
from .baseline import diff_baselines, list_baselines, load_baseline, save_baseline
from .diagnose import Diagnosis, diagnose_diff, diagnose_scan
from .firewall import evaluate_port_exposure, get_firewall_state
from .sockets import get_listening_sockets
from .utils import ANSI_BOLD, ANSI_CYAN, ANSI_DIM, badge, colorize, use_color_for

SUBCOMMANDS = frozenset({"scan", "exposed", "firewall", "snapshot", "diff", "-h", "--help", "-V", "--version"})


def _normalize_argv(argv: list[str]) -> list[str]:
    if not argv or argv[0] not in SUBCOMMANDS:
        return ["scan", *argv]
    return list(argv)


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, default=str))


def _section(title: str, use_color: bool) -> None:
    print()
    print(colorize(f"=== {title} ===", ANSI_CYAN, use_color))


def _print_diagnoses(diagnoses: list[Diagnosis], use_color: bool) -> None:
    _section("Diagnosis & Recommended Actions", use_color)
    for d in diagnoses:
        sev_label = "OK" if d.severity == "ok" else ("FAIL" if d.severity == "critical" else d.severity.upper())
        print(f"  {badge(sev_label, use_color)} {colorize(d.title, ANSI_BOLD, use_color)} ({d.code})")
        print(f"       {d.explanation}")
        for action in d.actions:
            print(f"       -> {action}")


def _exit_code_for_diagnoses(diagnoses: list[Diagnosis]) -> int:
    return 1 if any(d.severity == "critical" for d in diagnoses) else 0


def _collect_annotated(tcp: bool = True, udp: bool = True) -> tuple[list[dict[str, Any]], dict[str, Any], str | None]:
    sock_res = get_listening_sockets(tcp=tcp, udp=udp, enrich=True)
    fw = get_firewall_state()
    annotated: list[dict[str, Any]] = []
    for s in sock_res["sockets"]:
        ev = evaluate_port_exposure(s, fw)
        annotated.append({**s, "exposure": ev["exposure"], "exposure_reason": ev["reason"]})
    return annotated, fw, sock_res.get("error")


def _print_socket_table(sockets: list[dict[str, Any]], use_color: bool) -> None:
    if not sockets:
        print("  No matching listening sockets.")
        return
    print(f"  {'EXPOSURE':<12} {'PROTO/PORT':<11} {'SCOPE':<10} {'BIND':<22} {'PROCESS/UNIT'}")
    print(f"  {'-' * 12} {'-' * 11} {'-' * 10} {'-' * 22} {'-' * 26}")
    exp_badge_map = {
        "exposed": "EXPOSED",
        "restricted": "RESTRICTED",
        "blocked": "BLOCKED",
        "local-only": "LOCAL",
        "multicast": "MULTICAST",
        "unknown-fw": "UNKNOWN",
    }
    for s in sockets:
        b_label = exp_badge_map.get(s["exposure"], s["exposure"].upper())
        pp = f"{s['proto']}/{s['port']}"
        bind = f"{s['addr']}%{s['iface']}" if s.get("iface") else s["addr"]
        proc = s.get("process") or "-"
        if s.get("pid"):
            proc += f"({s['pid']})"
        if s.get("unit"):
            proc += f" [{s['unit']}]"
        if s.get("risk_label"):
            proc += f"  ! {s['risk_label']}"
        print(f"  {badge(b_label, use_color):<20} {pp:<11} {s['scope']:<10} {bind[:22]:<22} {proc}")


def _proto_flags(args: argparse.Namespace) -> tuple[bool, bool]:
    if args.tcp and not args.udp:
        return True, False
    if args.udp and not args.tcp:
        return False, True
    return True, True


def cmd_scan(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    tcp, udp = _proto_flags(args)
    sockets, fw, err = _collect_annotated(tcp=tcp, udp=udp)
    if err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    displayed = sockets
    if args.no_loopback:
        displayed = [s for s in displayed if s["scope"] != "loopback"]
    if args.no_multicast:
        displayed = [s for s in displayed if s["scope"] != "multicast"]

    diagnoses = diagnose_scan(sockets, fw)
    if args.json:
        _print_json({"firewall": fw, "sockets": displayed, "diagnoses": [d.to_dict() for d in diagnoses]})
        return _exit_code_for_diagnoses(diagnoses)

    print(colorize("PortAudit Effective Exposure Report", ANSI_BOLD, use_color))
    _section("Firewall Summary", use_color)
    fw_lvl = "OK" if fw["status"] == "active" else ("WARN" if fw["status"] in {"inactive", "none"} else "INFO")
    print(f"  {badge(fw_lvl, use_color)} Backend: {fw['backend']}  |  Status: {fw['status']}  |  Default IN: {fw['default_incoming']}  |  Rules: {len(fw.get('rules') or [])}")
    if fw.get("note"):
        print(colorize(f"       Note: {fw['note']}", ANSI_DIM, use_color))

    _section(f"Listening Sockets ({len(displayed)})", use_color)
    _print_socket_table(displayed, use_color)
    _print_diagnoses(diagnoses, use_color)
    return _exit_code_for_diagnoses(diagnoses)


def cmd_exposed(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    tcp, udp = _proto_flags(args)
    sockets, fw, err = _collect_annotated(tcp=tcp, udp=udp)
    if err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    exposed = [s for s in sockets if s["exposure"] in {"exposed", "restricted", "unknown-fw"}]
    diagnoses = diagnose_scan(sockets, fw)
    if args.json:
        _print_json({"firewall": fw, "exposed": exposed, "diagnoses": [d.to_dict() for d in diagnoses]})
        return _exit_code_for_diagnoses(diagnoses)

    _section(f"Network-Exposed / Unverified Sockets ({len(exposed)})", use_color)
    _print_socket_table(exposed, use_color)
    _print_diagnoses(diagnoses, use_color)
    return _exit_code_for_diagnoses(diagnoses)


def cmd_firewall(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    fw = get_firewall_state()
    if args.json:
        _print_json(fw)
        return 0

    _section("Firewall Inspection", use_color)
    lvl = "OK" if fw["status"] == "active" else ("WARN" if fw["status"] in {"inactive", "none"} else "INFO")
    print(f"  {badge(lvl, use_color)} Backend: {fw['backend']}  |  Status: {fw['status']}  |  Default IN: {fw['default_incoming']}")
    if fw.get("note"):
        print(f"       {fw['note']}")
    rules = fw.get("rules") or []
    if rules:
        print()
        print(f"  Parsed Incoming Rules ({len(rules)}):")
        for r in rules:
            port_txt = f"{r['port_start']}" if r["port_start"] == r["port_end"] else f"{r['port_start']}-{r['port_end']}"
            print(f"    - {r['action'].upper():<6} {r['proto']}/{port_txt:<11} from {r['source']}")
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    data_dir = pathlib.Path(args.data_dir) if args.data_dir else None
    sockets, fw, err = _collect_annotated(tcp=True, udp=True)
    if err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    saved = save_baseline(sockets, fw, label=args.label, data_dir=data_dir)
    if args.json:
        _print_json({k: v for k, v in saved.items() if k != "sockets"} | {"socket_count": len(sockets)})
        return 0

    _section("Baseline Snapshot Saved", use_color)
    print(f"  {badge('OK', use_color)} Sockets : {len(sockets)} listening socket(s)")
    print(f"       Firewall: {fw['backend']} ({fw['status']}, default_in={fw['default_incoming']})")
    if saved.get("label"):
        print(f"       Label   : {saved['label']}")
    print(f"       File    : {saved['baseline_path']}")
    print("       Compare : pau diff")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    use_color = use_color_for()
    data_dir = pathlib.Path(args.data_dir) if args.data_dir else None
    try:
        if args.baseline:
            baseline = load_baseline(args.baseline)
        else:
            existing = list_baselines(data_dir=data_dir)
            if not existing:
                print("No baseline snapshot found. Create one first with: pau snapshot", file=sys.stderr)
                return 2
            baseline = existing[0]
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    sockets, fw, err = _collect_annotated(tcp=True, udp=True)
    if err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    diff = diff_baselines(baseline, sockets, fw)
    diagnoses = diagnose_diff(diff)
    diff["diagnoses"] = [d.to_dict() for d in diagnoses]

    if args.json:
        _print_json(diff)
        return _exit_code_for_diagnoses(diagnoses)

    _section("Baseline Drift Report", use_color)
    print(f"  Baseline: {diff['baseline_timestamp']}" + (f" ({diff['baseline_label']})" if diff.get("baseline_label") else ""))
    if diff["firewall_changed"]:
        print(f"  {badge('WARN', use_color)} Firewall drift: {'; '.join(diff['firewall_changes'])}")
    if diff["added"]:
        print("  Added ports:")
        for a in diff["added"]:
            print(f"    + {a['proto']}/{a['port']:<6} exposure={a['exposure']} procs={','.join(a['processes']) or '-'}")
    if diff["removed"]:
        print("  Removed ports:")
        for r in diff["removed"]:
            print(f"    - {r['proto']}/{r['port']:<6} was={r['exposure']}")
    if diff["exposure_changed"]:
        print("  Exposure / scope changes:")
        for c in diff["exposure_changed"]:
            print(f"    ~ {c['proto']}/{c['port']:<6} {c['before_exposure']} -> {c['after_exposure']}")
    if diff["process_changed"]:
        print("  Process changes:")
        for p in diff["process_changed"]:
            print(f"    * {p['proto']}/{p['port']:<6} {','.join(p['before_processes'])} -> {','.join(p['after_processes'])}")

    _print_diagnoses(diagnoses, use_color)
    return _exit_code_for_diagnoses(diagnoses)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pau",
        description=(
            "Zero-dependency Linux diagnostic CLI that correlates listening sockets with "
            "ufw/firewalld/nftables rules to show effective port exposure and baseline drift."
        ),
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan listening sockets and correlate with firewall rules (default)")
    p_scan.add_argument("--tcp", action="store_true", help="Show TCP sockets only")
    p_scan.add_argument("--udp", action="store_true", help="Show UDP sockets only")
    p_scan.add_argument("--no-loopback", action="store_true", help="Hide loopback-only listeners")
    p_scan.add_argument("--no-multicast", action="store_true", help="Hide multicast listeners")
    p_scan.add_argument("--json", action="store_true", help="Output JSON")
    p_scan.set_defaults(func=cmd_scan)

    p_exp = sub.add_parser("exposed", help="Show only network-exposed, restricted, or firewall-unverified sockets")
    p_exp.add_argument("--tcp", action="store_true", help="Show TCP sockets only")
    p_exp.add_argument("--udp", action="store_true", help="Show UDP sockets only")
    p_exp.add_argument("--json", action="store_true", help="Output JSON")
    p_exp.set_defaults(func=cmd_exposed)

    p_fw = sub.add_parser("firewall", help="Inspect detected firewall backend, policy, and parsed incoming rules")
    p_fw.add_argument("--json", action="store_true", help="Output JSON")
    p_fw.set_defaults(func=cmd_firewall)

    p_snap = sub.add_parser("snapshot", help="Save current socket and firewall baseline JSON snapshot")
    p_snap.add_argument("--label", default=None, help="Optional human-readable label")
    p_snap.add_argument("--data-dir", default=None, help="Override baseline storage directory")
    p_snap.add_argument("--json", action="store_true", help="Output JSON")
    p_snap.set_defaults(func=cmd_snapshot)

    p_diff = sub.add_parser("diff", help="Compare current sockets and firewall state against saved baseline")
    p_diff.add_argument("--baseline", default=None, help="Path to a specific baseline JSON file")
    p_diff.add_argument("--data-dir", default=None, help="Override baseline storage directory")
    p_diff.add_argument("--json", action="store_true", help="Output JSON")
    p_diff.set_defaults(func=cmd_diff)

    return parser


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    normalized = _normalize_argv(raw)
    parser = build_parser()
    args = parser.parse_args(normalized)
    return int(args.func(args))
