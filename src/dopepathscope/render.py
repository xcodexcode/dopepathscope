from __future__ import annotations

import json
from typing import Any

from .models import Analysis


def render_analysis_text(analysis: Analysis) -> str:
    lines = [
        f"Verdict: {analysis.verdict}",
        f"Confidence: {analysis.confidence}",
        "",
        "Flow",
    ]
    if analysis.flow.source:
        lines.append(f"  source: {analysis.flow.source}")
    lines.extend(
        [
            f"  destination: {analysis.flow.destination}",
            f"  protocol: {analysis.flow.protocol}",
            f"  port: {analysis.flow.port if analysis.flow.port is not None else '-'}",
            "",
            "Path",
        ]
    )
    lines.append(f"  route: {analysis.route.describe() if analysis.route else 'not found'}")
    if analysis.firewall:
        lines.append(
            f"  firewall: {analysis.firewall.engine} {analysis.firewall.chain} "
            f"rule {analysis.firewall.index or '-'} {analysis.firewall.verdict}"
        )
    else:
        lines.append("  firewall: no matching terminal rule found")

    lines.extend(["", "Root Cause", f"  {analysis.root_cause}", "", "Evidence"])
    for item in analysis.evidence:
        lines.append(f"  - [{item.severity}] {item.title}: {item.detail}")

    lines.extend(["", "Next Checks"])
    for check in analysis.next_checks:
        lines.append(f"  - {check}")

    return "\n".join(lines)


def render_analysis_json(analysis: Analysis) -> str:
    return json.dumps(analysis.to_dict(), indent=2, sort_keys=True)


def render_report(analysis: Analysis, snapshot: dict[str, Any]) -> str:
    host = snapshot.get("host", {})
    lines = [
        f"# Path Report: {analysis.flow.destination}",
        "",
        "## Summary",
        "",
        f"- Verdict: `{analysis.verdict}`",
        f"- Confidence: `{analysis.confidence}`",
        f"- Host: `{host.get('name', 'unknown')}`",
        f"- Captured: `{host.get('captured_at', 'unknown')}`",
        "",
        "## Flow",
        "",
    ]
    if analysis.flow.source:
        lines.append(f"- Source: `{analysis.flow.source}`")
    lines.extend(
        [
            f"- Destination: `{analysis.flow.destination}`",
            f"- Protocol: `{analysis.flow.protocol}`",
            f"- Port: `{analysis.flow.port if analysis.flow.port is not None else '-'}`",
            "",
            "## Path",
            "",
            f"- Route: `{analysis.route.describe() if analysis.route else 'not found'}`",
        ]
    )
    if analysis.firewall:
        lines.append(
            f"- Firewall: `{analysis.firewall.engine}` `{analysis.firewall.chain}` "
            f"rule `{analysis.firewall.index or '-'}` `{analysis.firewall.verdict}`"
        )
    else:
        lines.append("- Firewall: no matching terminal rule found")

    lines.extend(["", "## Root Cause", "", analysis.root_cause, "", "## Evidence", ""])
    for item in analysis.evidence:
        lines.append(f"- **{item.title}** ({item.severity}): {item.detail}")

    lines.extend(["", "## Next Checks", ""])
    for check in analysis.next_checks:
        lines.append(f"- {check}")

    lines.append("")
    return "\n".join(lines)


def render_diff_text(diff: dict[str, Any]) -> str:
    lines = ["Snapshot Diff", ""]
    scalar_keys = [
        "host_changed",
        "interface_count",
        "address_count",
        "route_count",
        "rule_count",
        "iptables_changed",
        "nftables_changed",
    ]
    for key in scalar_keys:
        lines.append(f"{key}: {diff[key]}")

    for key in ("interfaces_added", "interfaces_removed", "routes_added", "routes_removed"):
        values = sorted(diff[key])
        lines.extend(["", key.replace("_", " ").title()])
        if values:
            lines.extend(f"  - {value}" for value in values)
        else:
            lines.append("  - none")

    return "\n".join(lines)
