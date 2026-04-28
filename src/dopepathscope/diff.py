from __future__ import annotations

import hashlib
import json
from typing import Any


def snapshot_diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    return {
        "host_changed": before.get("host", {}).get("name") != after.get("host", {}).get("name"),
        "interface_count": count_delta(before, after, "interfaces"),
        "address_count": count_delta(before, after, "addresses"),
        "route_count": count_delta(before, after, "routes"),
        "rule_count": count_delta(before, after, "rules"),
        "iptables_changed": digest(before.get("iptables_save", "")) != digest(after.get("iptables_save", "")),
        "nftables_changed": digest(before.get("nftables")) != digest(after.get("nftables")),
        "routes_added": route_keys(after) - route_keys(before),
        "routes_removed": route_keys(before) - route_keys(after),
        "interfaces_added": interface_names(after) - interface_names(before),
        "interfaces_removed": interface_names(before) - interface_names(after),
    }


def count_delta(before: dict[str, Any], after: dict[str, Any], key: str) -> int:
    return len(after.get(key, [])) - len(before.get(key, []))


def digest(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True) if not isinstance(value, str) else value
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def route_keys(snapshot: dict[str, Any]) -> set[str]:
    keys = set()
    for route in snapshot.get("routes", []):
        dst = route.get("dst", "default")
        dev = route.get("dev", "-")
        gateway = route.get("gateway", "-")
        table = route.get("table", "-")
        keys.add(f"{dst} via {gateway} dev {dev} table {table}")
    return keys


def interface_names(snapshot: dict[str, Any]) -> set[str]:
    return {str(item.get("ifname")) for item in snapshot.get("interfaces", []) if item.get("ifname")}
