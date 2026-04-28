from __future__ import annotations

import json
import platform
import shlex
import socket
import subprocess
from datetime import datetime, timezone
from typing import Any

from .models import Flow


DEFAULT_TIMEOUT = 6


def run_command(args: list[str], timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    started = datetime.now(timezone.utc).isoformat()
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "command": shlex.join(args),
            "started_at": started,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except FileNotFoundError:
        return {
            "command": shlex.join(args),
            "started_at": started,
            "returncode": 127,
            "stdout": "",
            "stderr": f"{args[0]} not found",
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": shlex.join(args),
            "started_at": started,
            "returncode": 124,
            "stdout": exc.stdout or "",
            "stderr": f"command timed out after {timeout}s",
        }


def parse_json_command(result: dict[str, Any], fallback: Any) -> Any:
    if result.get("returncode") != 0 or not result.get("stdout"):
        return fallback

    try:
        return json.loads(result["stdout"])
    except json.JSONDecodeError:
        return fallback


def collect_snapshot(flow: Flow | None = None) -> dict[str, Any]:
    commands: dict[str, dict[str, Any]] = {}

    commands["ip_link"] = run_command(["ip", "-j", "link", "show"])
    commands["ip_addr"] = run_command(["ip", "-j", "address", "show"])
    commands["ip_route"] = run_command(["ip", "-j", "route", "show", "table", "all"])
    commands["ip_rule"] = run_command(["ip", "-j", "rule", "show"])
    commands["nft_ruleset"] = run_command(["nft", "-j", "list", "ruleset"])
    commands["iptables_save"] = run_command(["iptables-save"])
    commands["ss"] = run_command(["ss", "-Htunap"])

    route_queries: list[dict[str, Any]] = []
    if flow is not None:
        route_queries.append(collect_route_query(flow))

    snapshot = {
        "schema_version": 1,
        "host": {
            "name": socket.gethostname(),
            "platform": platform.platform(),
            "captured_at": datetime.now(timezone.utc).isoformat(),
        },
        "interfaces": parse_json_command(commands["ip_link"], []),
        "addresses": parse_json_command(commands["ip_addr"], []),
        "routes": parse_json_command(commands["ip_route"], []),
        "rules": parse_json_command(commands["ip_rule"], []),
        "nftables": parse_json_command(commands["nft_ruleset"], None),
        "iptables_save": commands["iptables_save"].get("stdout", ""),
        "sockets": commands["ss"].get("stdout", ""),
        "route_queries": route_queries,
        "commands": commands,
    }
    return snapshot


def collect_route_query(flow: Flow) -> dict[str, Any]:
    args = ["ip", "-j", "route", "get", flow.destination]
    if flow.source:
        args.extend(["from", flow.source])
    result = run_command(args)
    parsed = parse_json_command(result, None)

    if parsed is None:
        fallback_args = ["ip", "route", "get", flow.destination]
        if flow.source:
            fallback_args.extend(["from", flow.source])
        result = run_command(fallback_args)
        parsed = parse_route_get_text(result.get("stdout", ""))

    return {
        "flow": {
            "source": flow.source,
            "destination": flow.destination,
            "protocol": flow.protocol,
            "port": flow.port,
        },
        "result": parsed,
        "command": result,
    }


def parse_route_get_text(output: str) -> list[dict[str, Any]]:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return []

    tokens = lines[0].split()
    route: dict[str, Any] = {"dst": tokens[0]}
    index = 1
    while index < len(tokens):
        token = tokens[index]
        if token == "via" and index + 1 < len(tokens):
            route["gateway"] = tokens[index + 1]
            index += 2
        elif token == "dev" and index + 1 < len(tokens):
            route["dev"] = tokens[index + 1]
            index += 2
        elif token == "src" and index + 1 < len(tokens):
            route["prefsrc"] = tokens[index + 1]
            index += 2
        elif token == "table" and index + 1 < len(tokens):
            route["table"] = tokens[index + 1]
            index += 2
        else:
            index += 1
    return [route]
