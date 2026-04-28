# dopepathscope

dopepathscope is a Linux packet-path debugger for network engineers. It collects host routing, policy routing, interfaces, firewall state, and optional flow probes, then explains why a destination is reachable, blocked, ambiguous, or missing a route.

It is built for the kind of troubleshooting session where `ip route get`, `ip rule`, `nft`, `iptables-save`, `ss`, and notes from the incident bridge all end up scattered across terminals. dopepathscope turns that evidence into a repeatable snapshot and a readable path explanation.

## What It Does

- Captures Linux network state into portable JSON snapshots
- Explains packet paths for TCP, UDP, and ICMP flows
- Parses `ip route get` output, policy routing signals, interface addresses, nftables, and iptables-save rules
- Calls out likely blockers such as explicit DROP/REJECT rules, missing routes, down interfaces, and unresolved route decisions
- Produces terminal output, JSON output, and Markdown incident reports
- Diffs two snapshots to show route, rule, interface, and firewall changes
- Runs with the Python standard library only

## Install

```bash
python3 -m pip install .
```

For development:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests
```

## Quick Start

Capture the current host:

```bash
dopepathscope snapshot --output host.json
```

Explain a live flow:

```bash
dopepathscope explain 10.20.4.18 --source 10.10.1.24 --tcp 443
```

Explain from a saved snapshot:

```bash
dopepathscope explain 10.20.4.18 --source 10.10.1.24 --tcp 443 --snapshot host.json
```

Generate a Markdown report:

```bash
dopepathscope report --snapshot host.json --to 10.20.4.18 --tcp 443 --output incident.md
```

Compare before and after:

```bash
dopepathscope diff before.json after.json
```

## Example Output

```text
Verdict: blocked
Confidence: high

Flow
  source: 10.10.1.24
  destination: 10.20.4.18
  protocol: tcp
  port: 443

Path
  route: 10.20.4.18 via 10.10.1.1 dev eth0 src 10.10.1.24
  firewall: iptables FORWARD rule 12 rejects tcp/443

Root Cause
  The route resolves, but forwarding is blocked by an explicit firewall rule.

Next Checks
  - Confirm the rule owner and intended change window.
  - Check counters on the matching rule while reproducing the flow.
  - Validate the reverse path before changing policy.
```

## Snapshot Coverage

dopepathscope collects what it can without assuming root. Some collectors become richer with elevated privileges:

| Collector | Command | Notes |
| --- | --- | --- |
| Interfaces | `ip -j link show` | Works on most Linux hosts |
| Addresses | `ip -j address show` | Includes IPv4 and IPv6 |
| Routes | `ip -j route show table all` | Includes non-main tables when allowed |
| Rules | `ip -j rule show` | Policy routing context |
| Route decision | `ip -j route get` | Captured for requested flows |
| nftables | `nft -j list ruleset` | May require privileges |
| iptables | `iptables-save` | May require privileges |
| Sockets | `ss -Htunap` | Process names may require privileges |

## Design

The project is split into small modules:

```text
dopepathscope/
|-- analyzer.py      path reasoning and verdicts
|-- cli.py           command-line interface
|-- collector.py     Linux command collection
|-- diff.py          snapshot comparison
|-- firewall.py      iptables and nftables matching
|-- models.py        typed flow and result objects
|-- render.py        terminal, JSON, and Markdown rendering
`-- snapshot.py      snapshot loading and validation
```

The analyzer intentionally reports evidence and confidence instead of pretending every network can be fully inferred from one host. When it cannot prove a hop, it says so and points to the next useful check.

## Safety

dopepathscope does not modify the system. It reads command output and writes reports or snapshots only when requested.

## License

MIT
