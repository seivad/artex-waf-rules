import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import waf_report as waf


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.event = dict(ruleId="r1", description="Scanner", action="block",
                          source="firewallCustom", clientRequestHttpHost="www.example.com")

    def test_local_actions_hosts_and_privacy(self):
        second = dict(Source="firewallCustom", RuleID="r1", Description="Scanner",
                      ClientRequestHost="www.example.com", Action="log", ClientIP="192.0.2.1")
        rows = [self.event, second, dict(self.event, action="skip", ruleId="r2"),
                dict(self.event, clientRequestHttpHost="other.example.com")]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "data"
            for data in [json.dumps(rows), "\n".join(map(json.dumps, rows))]:
                path.write_text(data)
                report = waf.report(waf.read_events(path), "www.example.com")
                self.assertIn("3 events", report)
                self.assertIn("Rule r1\n1 block, 1 log", report)
                self.assertIn("Rule r2\n1 skip", report)
                self.assertNotIn("192.0.2.1", report)
                self.assertNotIn("other.example.com", report)
            path.write_text(json.dumps(second))
            self.assertIn("1 log", waf.report(waf.read_events(path)))

    def payload(self, rows):
        return {"data": {"viewer": {"zones": [{"firewallEventsAdaptiveGroups": rows}]}}}

    def test_grouped(self):
        rows = [{"dimensions": dict(self.event, source="firewallManaged", action=action), "count": n}
                for action, n in [("managedChallenge", 50), ("managedChallengeBypassed", 4)]]
        text = waf.report(waf.groups(self.payload(rows)))
        self.assertIn("Managed rules", text)
        self.assertIn("50 managedChallenge, 4 managedChallengeBypassed", text)

    def test_incomplete(self):
        for payload in [self.payload([{}]*1000), {"errors": [{"message": "denied"}]},
                        {"data": {"viewer": {"zones": []}}}]:
            with self.assertRaises(ValueError):
                waf.groups(payload)
        with self.assertRaises(ValueError):
            waf.report([({"Name": "rule", "Value": 55}, 1)])

    @patch("waf_report.http.client.HTTPSConnection")
    def test_query(self, connect):
        response = connect.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps(self.payload([]))
        end = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        waf.fetch("a"*32, "dummy", end-dt.timedelta(minutes=15), end, "www.example.com")
        args = connect.return_value.request.call_args.args
        self.assertEqual(args[:2], ("POST", "/client/v4/graphql"))
        filters = json.loads(args[2])["variables"]["filter"]
        self.assertEqual(filters["datetime_geq"], "2025-12-31T23:45:00Z")
        self.assertEqual(filters["datetime_lt"], "2026-01-01T00:00:00Z")
        self.assertEqual(filters["clientRequestHttpHost"], "www.example.com")


if __name__ == "__main__":
    unittest.main()
