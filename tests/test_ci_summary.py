"""Test di ci_summary.py: nel log di un repo pubblico non deve uscire nulla dell'account."""

import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import ci_summary  # noqa: E402

REPORT = {"account": "111122223333", "caller_arn": "arn:aws:iam::111122223333:role/lab", "risk_score": 25,
          "services": ["ec2"], "errors": ["ec2:DescribeSecurityGroups in eu-west-1: AccessDenied"],
          "findings": [{"service": "ec2", "resource": "sg-0abc (bastion)", "severity": "HIGH",
                        "title": "Sensitive port open", "detail": "TCP 22", "region": "eu-west-1"}]}


class CiSummaryTests(unittest.TestCase):
    def run_main(self, data):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(data, handle)
            out, err = io.StringIO(), io.StringIO()
            return ci_summary.main([path], out=out, err=err), out.getvalue(), err.getvalue()

    def test_only_numbers_come_out(self):
        code, out, err = self.run_main(REPORT)
        self.assertEqual(code, 0)
        self.assertIn("Risk score: 25/100", out)
        self.assertIn("high 1", out)
        self.assertIn("could not run: 1", out)
        for private in ("111122223333", "arn:", "sg-0abc", "bastion", "eu-west-1", "TCP"):
            self.assertNotIn(private, out + err)

    def test_missing_or_incomplete_report_fails(self):
        self.assertEqual(self.run_main({})[0], 2)
        self.assertEqual(ci_summary.main(["/nope.json"], out=io.StringIO(), err=io.StringIO()), 2)


if __name__ == "__main__":
    unittest.main()
