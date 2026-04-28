from __future__ import annotations

import ipaddress
import shlex
from typing import Any

from .models import FirewallDecision, Flow


BLOCKING_TARGETS = {"DROP", "REJECT"}
ALLOW_TARGETS = {"ACCEPT"}
FLOW_CHAINS = ("OUTPUT", "FORWARD", "INPUT")


def find_firewall_decision(snapshot: dict[str, Any], flow: Flow) -> FirewallDecision | None:
    iptables = match_iptables(snapshot.get("iptables_save", ""), flow)
    if iptables is not None:
        return iptables

    nft = match_nftables(snapshot.get("nftables"), flow)
    if nft is not None:
        return nft

    return None


def match_iptables(iptables_save: str, flow: Flow) -> FirewallDecision | None:
    if not iptables_save.strip():
        return None

    candidates: list[FirewallDecision] = []
    for index, raw_line in enumerate(iptables_save.splitlines(), start=1):
        line = raw_line.strip()
        if not line.startswith("-A "):
            continue

        try:
            tokens = shlex.split(line)
        except ValueError:
            continue

        parsed = parse_iptables_rule(tokens)
        if parsed["chain"] not in FLOW_CHAINS:
            continue
        if not rule_matches_flow(parsed, flow):
            continue

        target = str(parsed.get("target") or "").upper()
        if target in BLOCKING_TARGETS:
            return FirewallDecision(
                verdict="reject" if target == "REJECT" else "drop",
                engine="iptables",
                chain=parsed["chain"],
                rule=line,
                index=index,
                confidence="high",
            )
        if target in ALLOW_TARGETS:
            candidates.append(
                FirewallDecision(
                    verdict="accept",
                    engine="iptables",
                    chain=parsed["chain"],
                    rule=line,
                    index=index,
                    confidence="medium",
                )
            )

    return candidates[0] if candidates else None


def parse_iptables_rule(tokens: list[str]) -> dict[str, Any]:
    parsed: dict[str, Any] = {
        "chain": "",
        "protocol": None,
        "source": None,
        "destination": None,
        "dport": None,
        "target": None,
    }

    index = 0
    while index < len(tokens):
        token = tokens[index]
        value = tokens[index + 1] if index + 1 < len(tokens) else None

        if token == "-A" and value:
            parsed["chain"] = value
            index += 2
        elif token in {"-p", "--protocol"} and value:
            parsed["protocol"] = value.lower()
            index += 2
        elif token in {"-s", "--source"} and value:
            parsed["source"] = value
            index += 2
        elif token in {"-d", "--destination"} and value:
            parsed["destination"] = value
            index += 2
        elif token in {"--dport", "--destination-port"} and value:
            parsed["dport"] = value
            index += 2
        elif token == "-j" and value:
            parsed["target"] = value
            index += 2
        else:
            index += 1

    return parsed


def rule_matches_flow(rule: dict[str, Any], flow: Flow) -> bool:
    protocol = rule.get("protocol")
    if protocol and protocol != flow.protocol:
        return False

    dport = rule.get("dport")
    if dport and flow.port is not None and not port_matches(dport, flow.port):
        return False
    if dport and flow.port is None:
        return False

    if flow.source and rule.get("source") and not ip_matches(flow.source, rule["source"]):
        return False

    if rule.get("destination") and not ip_matches(flow.destination, rule["destination"]):
        return False

    return True


def ip_matches(ip_value: str, cidr: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_value)
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return ip in network


def port_matches(rule_port: str, flow_port: int) -> bool:
    if ":" in rule_port:
        left, right = rule_port.split(":", 1)
        start = int(left or 0)
        end = int(right or 65535)
        return start <= flow_port <= end
    try:
        return int(rule_port) == flow_port
    except ValueError:
        return False


def match_nftables(nftables: Any, flow: Flow) -> FirewallDecision | None:
    if not isinstance(nftables, dict):
        return None

    rules = nftables.get("nftables", [])
    for index, item in enumerate(rules, start=1):
        rule = item.get("rule") if isinstance(item, dict) else None
        if not isinstance(rule, dict):
            continue

        chain = str(rule.get("chain", ""))
        if chain.upper() not in FLOW_CHAINS and chain.lower() not in {"output", "forward", "input"}:
            continue

        expr = rule.get("expr", [])
        verdict = extract_nft_verdict(expr)
        if verdict is None:
            continue

        if nft_expr_mentions_flow(expr, flow):
            return FirewallDecision(
                verdict=verdict,
                engine="nftables",
                chain=chain,
                rule=str(expr),
                index=index,
                confidence="medium",
            )
    return None


def extract_nft_verdict(expr: list[Any]) -> str | None:
    for entry in expr:
        if not isinstance(entry, dict):
            continue
        if "accept" in entry:
            return "accept"
        if "drop" in entry:
            return "drop"
        if "reject" in entry:
            return "reject"
    return None


def nft_expr_mentions_flow(expr: list[Any], flow: Flow) -> bool:
    text = str(expr).lower()
    if flow.protocol not in text and "meta" in text:
        return False
    if flow.port is not None and str(flow.port) not in text:
        return False
    if flow.source and flow.source not in text:
        return False
    return flow.destination in text or flow.port is not None
