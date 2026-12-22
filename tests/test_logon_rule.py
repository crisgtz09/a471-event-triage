import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from logon_rule import RULE
from triage import triage


def event(seconds, event_id=4625, **fields):
    return {
        "event_id": event_id, "timestamp": f"2026-01-01T00:0{seconds // 60}:{seconds % 60:02}Z",
        "host": "LAB-01", "user": "Demo", "domain": "LAB", "source_ip": "192.0.2.10",
        **fields,
    }


class LogonRuleTests(unittest.TestCase):
    def findings(self, rows, threshold=2, window=300):
        return [f for f in triage(rows, threshold, window, rule=RULE)["findings"]
                if f["type"] == "success_after_failures"]

    def test_out_of_order_and_ip_match(self):
        lead, = self.findings([
            event(120, 4624, host="Lab-01", user="demo", domain="lab", source_ip="::ffff:192.0.2.10"),
            event(60, source_ip="192.0.2.20"), event(0),
        ])
        self.assertEqual(lead["priority"], "review")
        self.assertEqual(lead["failed_count"], 2)
        self.assertEqual(lead["failure_source_ips"], ["192.0.2.10", "192.0.2.20"])
        self.assertEqual(lead["success_source_ip"], "192.0.2.10")
        self.assertEqual(lead["source_ip_relation"], "match")
        self.assertEqual(lead["first_failure_at"], "2026-01-01T00:00:00+00:00")
        self.assertEqual(lead["last_failure_at"], "2026-01-01T00:01:00+00:00")
        self.assertEqual(lead["success_at"], "2026-01-01T00:02:00+00:00")

    def test_host_user_and_domain_must_match(self):
        for fields in ({"host": "LAB-02"}, {"user": "other"}, {"domain": "OTHER"}, {"domain": None}):
            with self.subTest(fields=fields):
                self.assertEqual(self.findings([event(0), event(1), event(2, 4624, **fields)]), [])

    def test_exact_window_and_timestamp_tie(self):
        self.assertEqual(len(self.findings([event(0), event(1), event(300, 4624)])), 1)
        self.assertEqual(self.findings([event(0), event(1), event(301, 4624)]), [])
        self.assertEqual(self.findings([event(0), event(1), event(1, 4624)]), [])
        self.assertEqual(self.findings([event(0), event(1, timestamp="2026-01-01T00:00:01"), event(2, 4624)]), [])

    def test_success_consumes_pending_failures(self):
        lead, = self.findings([event(0), event(1), event(2, 4624), event(3, 4624)])
        self.assertTrue(lead["success_at"].endswith("00:00:02+00:00"))
        self.assertEqual(self.findings([event(0), event(1, 4624), event(2), event(3, 4624)]), [])

    def test_other_and_missing_source_addresses(self):
        rows = [event(0), event(1, source_ip="-")]
        other, = self.findings(rows + [event(2, 4624, source_ip="192.0.2.30")])
        self.assertEqual(other["source_ip_relation"], "not_seen_in_known_failures")
        self.assertEqual(other["failures_without_source_ip"], 1)
        missing, = self.findings(rows + [event(2, 4624, source_ip="0.0.0.0")])
        self.assertEqual(missing["source_ip_relation"], "unknown")
        self.assertIsNone(missing["success_source_ip"])

    def test_wazuh_matches_windows_computer_not_collector(self):
        success = {"agent": {"name": "COLLECTOR"}, "data": {"win": {
            "system": {"eventID": "4624", "computer": "LAB-01", "systemTime": "2026-01-01T01:00:03+01:00"},
            "eventdata": {"targetUserName": "Demo", "targetDomainName": "LAB", "ipAddress": "192.0.2.10"},
        }}}
        lead, = self.findings([event(0), event(1), success])
        self.assertEqual(lead["host"], "lab-01")

    def test_nested_windows_computers_take_precedence_over_flat_collector(self):
        def forwarded(seconds, computer, event_id=4625):
            return event(seconds, event_id, host="COLLECTOR", data={"win": {
                "system": {"computer": computer},
            }})

        failures = [forwarded(0, "LAB-01"), forwarded(1, "LAB-02")]
        self.assertEqual(self.findings(failures + [forwarded(2, "LAB-03", 4624)]), [])
        match, = self.findings([failures[0], forwarded(1, "LAB-01"),
                                forwarded(2, "LAB-01", 4624)])
        self.assertEqual(match["host"], "lab-01")

    def test_forwarded_windows_events_need_an_originating_computer(self):
        rows = [event(seconds, event_id, host="COLLECTOR", data={"win": {"system": {}}})
                for seconds, event_id in ((0, 4625), (1, 4625), (2, 4624))]
        self.assertEqual(self.findings(rows), [])
        for row in rows:
            row["Computer"] = "LAB-01"
        match, = self.findings(rows)
        self.assertEqual(match["host"], "lab-01")

    def test_cli_is_opt_in(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "logons.jsonl"
            path.write_text("\n".join(map(json.dumps, [event(0), event(1), event(2, 4624)])), encoding="utf-8")
            script = Path(__file__).resolve().parents[1] / "triage.py"
            command = [sys.executable, str(script), str(path), "--threshold", "2"]
            baseline = json.loads(subprocess.check_output(command))
            enabled = json.loads(subprocess.check_output(command + ["--rule", RULE]))
            self.assertEqual([f["type"] for f in baseline["findings"]], ["repeated_authentication_failures"])
            self.assertEqual(enabled["findings"][:-1], baseline["findings"])
            self.assertEqual(enabled["findings"][-1]["type"], "success_after_failures")
