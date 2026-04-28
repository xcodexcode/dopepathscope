# Snapshot Schema

Snapshots are JSON documents created by:

```bash
dopepathscope snapshot --output host.json
```

The schema is intentionally plain so it can be archived with incident notes, compared in code review, or attached to a ticket.

## Required Keys

| Key | Type | Description |
| --- | --- | --- |
| `schema_version` | number | Snapshot format version |
| `host` | object | Hostname, platform, and capture timestamp |
| `interfaces` | array | Parsed `ip -j link show` output |
| `addresses` | array | Parsed `ip -j address show` output |
| `routes` | array | Parsed `ip -j route show table all` output |
| `rules` | array | Parsed `ip -j rule show` output |
| `nftables` | object or null | Parsed `nft -j list ruleset` output |
| `iptables_save` | string | Raw `iptables-save` output |
| `sockets` | string | Raw `ss -Htunap` output |
| `route_queries` | array | Optional flow-specific route lookups |
| `commands` | object | Raw command metadata, stdout, stderr, and return codes |

## Route Query

`route_queries` stores the route decision for a requested flow:

```json
{
  "flow": {
    "source": "10.10.1.24",
    "destination": "10.20.4.18",
    "protocol": "tcp",
    "port": 443
  },
  "result": [
    {
      "dst": "10.20.4.18",
      "gateway": "10.10.1.1",
      "dev": "eth0",
      "prefsrc": "10.10.1.24"
    }
  ]
}
```

## Notes

- Command failures are retained instead of hidden.
- Privileged collectors may return empty data when the user lacks permission.
- Reports should include snapshots only after reviewing them for local hostnames or addresses that should not leave the environment.
