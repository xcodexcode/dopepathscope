from __future__ import annotations

import json
from pathlib import Path
from typing import Any


REQUIRED_KEYS = ("host", "interfaces", "addresses", "routes", "rules", "commands")


class SnapshotError(ValueError):
    pass


def load_snapshot(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise SnapshotError(f"Could not read snapshot: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"Snapshot is not valid JSON: {exc}") from exc

    validate_snapshot(data)
    return data


def write_snapshot(path: str | Path, snapshot: dict[str, Any]) -> None:
    Path(path).write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def validate_snapshot(snapshot: dict[str, Any]) -> None:
    if not isinstance(snapshot, dict):
        raise SnapshotError("Snapshot must be a JSON object.")

    missing = [key for key in REQUIRED_KEYS if key not in snapshot]
    if missing:
        raise SnapshotError(f"Snapshot is missing required keys: {', '.join(missing)}.")

    for key in ("interfaces", "addresses", "routes", "rules"):
        if not isinstance(snapshot[key], list):
            raise SnapshotError(f"Snapshot key '{key}' must be a list.")

    if not isinstance(snapshot["commands"], dict):
        raise SnapshotError("Snapshot key 'commands' must be an object.")
