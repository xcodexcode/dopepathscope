from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dopepathscope.analyzer import analyze
from dopepathscope.collector import parse_route_get_text
from dopepathscope.diff import snapshot_diff
from dopepathscope.firewall import match_iptables
from dopepathscope.models import Flow
from dopepathscope.snapshot import validate_snapshot


FIXTURE = ROOT / "tests" / "fixtures" / "blocked_snapshot.json"


class AnalyzerTests(unittest.TestCase):
    def load_fixture(self) -> dict:
        return json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_blocked_flow_is_explained(self) -> None:
        snapshot = self.load_fixture()
        flow = Flow(destination="10.20.4.18", source="10.10.1.24", protocol="tcp", port=443)

        analysis = analyze(snapshot, flow)

        self.assertEqual(analysis.verdict, "blocked")
        self.assertEqual(analysis.confidence, "high")
        self.assertIsNotNone(analysis.route)
        self.assertIsNotNone(analysis.firewall)
        self.assertIn("explicit firewall rule", analysis.root_cause)

    def test_accept_rule_is_detected(self) -> None:
        snapshot = self.load_fixture()
        flow = Flow(destination="10.20.4.18", source="10.10.1.24", protocol="tcp", port=80)

        decision = match_iptables(snapshot["iptables_save"], flow)

        self.assertIsNotNone(decision)
        self.assertEqual(decision.verdict, "accept")

    def test_route_get_text_parser_extracts_linux_route(self) -> None:
        output = "10.20.4.18 via 10.10.1.1 dev eth0 src 10.10.1.24 uid 1000\n    cache\n"

        parsed = parse_route_get_text(output)

        self.assertEqual(parsed[0]["dst"], "10.20.4.18")
        self.assertEqual(parsed[0]["gateway"], "10.10.1.1")
        self.assertEqual(parsed[0]["dev"], "eth0")
        self.assertEqual(parsed[0]["prefsrc"], "10.10.1.24")

    def test_snapshot_validation_accepts_fixture(self) -> None:
        validate_snapshot(self.load_fixture())

    def test_snapshot_diff_reports_route_changes(self) -> None:
        before = self.load_fixture()
        after = self.load_fixture()
        after["routes"].append({"dst": "192.0.2.0/24", "gateway": "10.10.1.254", "dev": "eth0"})

        diff = snapshot_diff(before, after)

        self.assertEqual(diff["route_count"], 1)
        self.assertTrue(any("192.0.2.0/24" in item for item in diff["routes_added"]))


if __name__ == "__main__":
    unittest.main()
