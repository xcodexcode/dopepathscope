from __future__ import annotations

from typing import Any

from .firewall import find_firewall_decision
from .models import Analysis, Evidence, Flow, RouteDecision


def analyze(snapshot: dict[str, Any], flow: Flow) -> Analysis:
    evidence: list[Evidence] = []
    route = find_route_decision(snapshot, flow)

    if route is None:
        evidence.append(
            Evidence(
                title="No route decision",
                detail="The snapshot does not contain a usable route for this flow.",
                severity="error",
            )
        )
        return Analysis(
            flow=flow,
            verdict="unrouted",
            confidence="medium",
            root_cause="No route to the destination was found in the available evidence.",
            evidence=tuple(evidence),
            next_checks=(
                "Run `ip route get` for the destination from the affected host.",
                "Check policy routing with `ip rule show` and non-main route tables.",
                "Verify that the destination address is correct and resolvable.",
            ),
        )

    evidence.append(
        Evidence(
            title="Route resolved",
            detail=route.describe(),
            source="ip route get",
            raw=route.raw,
        )
    )

    interface_warning = check_interface_state(snapshot, route.dev)
    if interface_warning is not None:
        evidence.append(interface_warning)
        return Analysis(
            flow=flow,
            verdict="unknown",
            confidence="medium",
            root_cause=f"The route uses interface {route.dev}, but that interface is not up in the snapshot.",
            route=route,
            evidence=tuple(evidence),
            next_checks=(
                f"Inspect `ip link show dev {route.dev}`.",
                "Check carrier, VLAN membership, and bridge membership for the interface.",
            ),
        )

    firewall = find_firewall_decision(snapshot, flow)
    if firewall and firewall.blocks:
        evidence.append(
            Evidence(
                title="Firewall block",
                detail=f"{firewall.engine} {firewall.chain} rule {firewall.index} {firewall.verdict}s the flow.",
                source=firewall.engine,
                severity="error",
            )
        )
        return Analysis(
            flow=flow,
            verdict="blocked",
            confidence=firewall.confidence,
            root_cause="The route resolves, but the flow is blocked by an explicit firewall rule.",
            route=route,
            firewall=firewall,
            evidence=tuple(evidence),
            next_checks=(
                "Confirm the rule owner and intended policy before changing it.",
                "Check counters on the matching rule while reproducing the flow.",
                "Validate the reverse path before allowing the traffic.",
            ),
        )

    if firewall and firewall.verdict == "accept":
        evidence.append(
            Evidence(
                title="Firewall allow",
                detail=f"{firewall.engine} {firewall.chain} rule {firewall.index} accepts the flow.",
                source=firewall.engine,
            )
        )

    return Analysis(
        flow=flow,
        verdict="reachable" if firewall and firewall.verdict == "accept" else "unknown",
        confidence="medium" if firewall and firewall.verdict == "accept" else "low",
        root_cause=(
            "Route and firewall evidence allow the flow."
            if firewall and firewall.verdict == "accept"
            else "The route resolves, but the snapshot does not prove the complete end-to-end path."
        ),
        route=route,
        firewall=firewall,
        evidence=tuple(evidence),
        next_checks=(
            "Run a live probe from the source namespace or host.",
            "Capture on the egress interface to confirm packets leave.",
            "Check the return path, remote firewall, and service listener.",
        ),
    )


def find_route_decision(snapshot: dict[str, Any], flow: Flow) -> RouteDecision | None:
    query = select_route_query(snapshot.get("route_queries", []), flow)
    if query is not None:
        route = route_from_query(query, flow)
        if route is not None:
            return route

    return route_from_table(snapshot.get("routes", []), flow)


def select_route_query(queries: list[dict[str, Any]], flow: Flow) -> dict[str, Any] | None:
    for query in queries:
        query_flow = query.get("flow", {})
        if query_flow.get("destination") != flow.destination:
            continue
        if flow.source and query_flow.get("source") != flow.source:
            continue
        return query
    return queries[0] if queries else None


def route_from_query(query: dict[str, Any], flow: Flow) -> RouteDecision | None:
    result = query.get("result")
    if isinstance(result, list) and result:
        record = result[0]
    elif isinstance(result, dict):
        record = result
    else:
        return None

    if "error" in record:
        return None

    return RouteDecision(
        destination=str(record.get("dst") or flow.destination),
        dev=record.get("dev"),
        gateway=record.get("gateway") or record.get("via"),
        preferred_source=record.get("prefsrc") or record.get("src"),
        table=str(record.get("table")) if record.get("table") is not None else None,
        raw=record,
    )


def route_from_table(routes: list[dict[str, Any]], flow: Flow) -> RouteDecision | None:
    default_route = None
    for route in routes:
        dst = route.get("dst") or route.get("destination")
        if dst == flow.destination:
            return RouteDecision(
                destination=flow.destination,
                dev=route.get("dev"),
                gateway=route.get("gateway"),
                preferred_source=route.get("prefsrc"),
                table=str(route.get("table")) if route.get("table") is not None else None,
                raw=route,
            )
        if dst == "default":
            default_route = route

    if default_route:
        return RouteDecision(
            destination=flow.destination,
            dev=default_route.get("dev"),
            gateway=default_route.get("gateway"),
            preferred_source=default_route.get("prefsrc"),
            table=str(default_route.get("table")) if default_route.get("table") is not None else None,
            raw=default_route,
        )

    return None


def check_interface_state(snapshot: dict[str, Any], dev: str | None) -> Evidence | None:
    if not dev:
        return None

    interfaces = snapshot.get("interfaces", [])
    for interface in interfaces:
        if interface.get("ifname") != dev:
            continue
        flags = {str(flag).upper() for flag in interface.get("flags", [])}
        operstate = str(interface.get("operstate", "")).upper()
        if "UP" not in flags and operstate not in {"UP", "UNKNOWN"}:
            return Evidence(
                title="Interface not up",
                detail=f"{dev} state is {operstate or 'not reported'}.",
                source="ip link",
                severity="warning",
                raw=interface,
            )
    return None
