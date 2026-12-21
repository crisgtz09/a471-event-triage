import unittest
from triage import normalize, triage
class Tests(unittest.TestCase):
    def test_wazuh(self):
        e = normalize({"agent":{"name":"LAB-01"},"data":{"win":{"system":{"eventID":"4625","systemTime":"2026-01-01T00:00:00Z"},"eventdata":{"targetUserName":"demo"}}}})
        self.assertEqual(e["event_id"],4625)
        self.assertEqual(e["host"],"LAB-01")
    def test_burst(self):
        events=[{"event_id":4625,"host":"LAB","user":"demo","timestamp":f"2026-01-01T00:00:0{i}Z"} for i in range(5)]
        result=triage(reversed(events))
        self.assertEqual(result["findings"][0]["count"],5)
    def test_no_unknown_correlation(self):
        events=[{"event_id":4625,"timestamp":"2026-01-01T00:00:00Z"}]*10
        self.assertFalse(triage(events)["findings"])
    def test_not_same_window(self):
        events=[{"event_id":4625,"host":"LAB","user":"demo","timestamp":f"2026-01-01T0{i}:00:00Z"} for i in range(5)]
        self.assertFalse(triage(events)["findings"])
    def test_window_boundary(self):
        events = [{"event_id": 4625, "host": "LAB", "user": "demo", "timestamp": stamp}
                  for stamp in ("2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z")]
        self.assertEqual(triage(events, threshold=2, window=300)["findings"][0]["count"], 2)
        self.assertFalse(triage(events, threshold=2, window=299)["findings"])

    def test_audit_clear(self):
        self.assertEqual(triage([{"event_id":1102}])["findings"][0]["priority"],"high")
    def test_naive_time(self):
        self.assertEqual(triage([{"timestamp":"2026-01-01T00:00:00"}])["events_without_valid_timezone"],1)
if __name__=="__main__": unittest.main()
