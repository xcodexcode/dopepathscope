from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyzer import analyze
from .collector import collect_snapshot
from .diff import snapshot_diff
from .models import Flow
from .render import render_analysis_json, render_analysis_text, render_diff_text, render_report
from .snapshot import SnapshotError, load_snapshot, write_snapshot


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dopepathscope",
        description="Linux packet-path debugger for routing and firewall troubleshooting.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    snapshot = subcommands.add_parser("snapshot", help="capture Linux network state")
    snapshot.add_argument("-o", "--output", required=True, help="write snapshot JSON to this path")
    add_flow_arguments(snapshot, destination_required=False)
    snapshot.set_defaults(func=cmd_snapshot)

    explain = subcommands.add_parser("explain", help="explain a packet path")
    add_flow_arguments(explain, destination_required=True)
    explain.add_argument("--snapshot", help="read evidence from an existing snapshot")
    explain.add_argument("--json", action="store_true", help="print machine-readable JSON")
    explain.set_defaults(func=cmd_explain)

    report = subcommands.add_parser("report", help="write a Markdown path report")
    add_flow_arguments(report, destination_required=True)
    report.add_argument("--snapshot", required=True, help="read evidence from this snapshot")
    report.add_argument("-o", "--output", required=True, help="write Markdown report to this path")
    report.set_defaults(func=cmd_report)

    diff = subcommands.add_parser("diff", help="compare two snapshots")
    diff.add_argument("before")
    diff.add_argument("after")
    diff.set_defaults(func=cmd_diff)

    return parser


def add_flow_arguments(parser: argparse.ArgumentParser, destination_required: bool) -> None:
    if destination_required:
        parser.add_argument("destination", help="destination IP or hostname")
    else:
        parser.add_argument("--to", dest="destination", help="destination to include an ip route get query")
    parser.add_argument("--source", help="source IP address")
    protocol = parser.add_mutually_exclusive_group()
    protocol.add_argument("--tcp", type=valid_port, metavar="PORT", help="analyze TCP traffic")
    protocol.add_argument("--udp", type=valid_port, metavar="PORT", help="analyze UDP traffic")
    protocol.add_argument("--icmp", action="store_true", help="analyze ICMP traffic")


def valid_port(value: str) -> int:
    port = int(value)
    if port < 1 or port > 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def flow_from_args(args: argparse.Namespace) -> Flow | None:
    if not args.destination:
        return None

    if args.udp is not None:
        return Flow(destination=args.destination, source=args.source, protocol="udp", port=args.udp)
    if args.icmp:
        return Flow(destination=args.destination, source=args.source, protocol="icmp", port=None)
    return Flow(destination=args.destination, source=args.source, protocol="tcp", port=args.tcp)


def cmd_snapshot(args: argparse.Namespace) -> int:
    flow = flow_from_args(args)
    snapshot = collect_snapshot(flow)
    write_snapshot(args.output, snapshot)
    print(f"wrote {args.output}")
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    flow = flow_from_args(args)
    if flow is None:
        raise SystemExit("destination is required")

    snapshot = load_snapshot(args.snapshot) if args.snapshot else collect_snapshot(flow)
    analysis = analyze(snapshot, flow)
    print(render_analysis_json(analysis) if args.json else render_analysis_text(analysis))
    return 0 if analysis.verdict != "blocked" else 2


def cmd_report(args: argparse.Namespace) -> int:
    flow = flow_from_args(args)
    if flow is None:
        raise SystemExit("destination is required")

    snapshot = load_snapshot(args.snapshot)
    analysis = analyze(snapshot, flow)
    Path(args.output).write_text(render_report(analysis, snapshot), encoding="utf-8")
    print(f"wrote {args.output}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    before = load_snapshot(args.before)
    after = load_snapshot(args.after)
    print(render_diff_text(snapshot_diff(before, after)))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SnapshotError as exc:
        print(f"snapshot error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
