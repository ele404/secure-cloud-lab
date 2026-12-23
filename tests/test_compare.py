"""Test di compare.py."""

import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import compare  # noqa: E402


def report(score, rating, findings, **extra):
    # uno scope completo, come lo scrive aws-security-audit
    return {"risk_score": score, "risk_rating": rating, "findings": findings, "account": "111122223333",
            "services": ["s3", "ec2", "iam"], "regions": ["eu-west-1"], "min_severity": "INFO", "errors": [], **extra}


def finding(service, resource, severity, title, region="global"):
    return {"service": service, "resource": resource, "severity": severity, "title": title, "region": region}


BEFORE = report(100, "Critical", [
    finding("s3", "public-bucket", "high", "Bucket ACL grants public access"),
    finding("ec2", "sg-1 (bastion)", "high", "Sensitive port open to the internet", "eu-west-1"),
    finding("iam", "root account", "critical", "Root account has no MFA"),
])
AFTER = report(15, "Moderate", [
    finding("ec2", "sg-1 (bastion)", "high", "Sensitive port open to the internet", "eu-west-1"),
    finding("s3", "new-bucket", "medium", "No public access block configured"),
])


class CompareTests(unittest.TestCase):
    def test_classification(self):
        result = compare.compare(BEFORE, AFTER)
        self.assertEqual({f["resource"] for f in result["fixed"]}, {"public-bucket", "root account"})
        self.assertEqual({f["resource"] for f in result["still_present"]}, {"sg-1 (bastion)"})
        self.assertEqual({f["resource"] for f in result["new"]}, {"new-bucket"})
        self.assertEqual((result["before_score"], result["after_score"]), (100, 15))

    def test_region_is_part_of_the_key(self):
        # Stesso titolo e risorsa ma regione diversa: sono due findings distinti.
        before = report(30, "Moderate", [finding("ec2", "sg-1", "high", "x", "eu-west-1")])
        after = report(30, "Moderate", [finding("ec2", "sg-1", "high", "x", "us-east-1")])
        result = compare.compare(before, after)
        self.assertEqual(len(result["fixed"]), 1)
        self.assertEqual(len(result["new"]), 1)

    def test_text_output(self):
        text = compare.render_text(compare.compare(BEFORE, AFTER))
        self.assertIn("100 (Critical) -> 15 (Moderate)", text)
        self.assertIn("[-85]", text)
        self.assertIn("Fixed:         2", text)
        self.assertIn("root account", text)

    def test_markdown_escapes(self):
        before = report(10, "Low", [finding("s3", "a|b", "high", "t|t")])
        md = compare.render_markdown(compare.compare(before, report(0, "Clean", [])))
        self.assertIn("a\\|b", md)
        self.assertIn("## Fixed (1)", md)


class CliTests(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = compare.main(argv, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def write(self, folder, name, data):
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return path

    def test_cli_and_markdown(self):
        with tempfile.TemporaryDirectory() as folder:
            b = self.write(folder, "before.json", BEFORE)
            a = self.write(folder, "after.json", AFTER)
            md = os.path.join(folder, "diff.md")
            code, out, _err = self.run_main([b, a, "--markdown", md])
            with open(md, encoding="utf-8") as handle:
                markdown = handle.read()
        self.assertEqual(code, 0)
        self.assertIn("-> 15", out)
        self.assertIn("before vs after", markdown)

    def test_fail_on_new(self):
        with tempfile.TemporaryDirectory() as folder:
            b = self.write(folder, "before.json", BEFORE)
            a = self.write(folder, "after.json", AFTER)
            code, _out, err = self.run_main([b, a, "--fail-on-new"])
        self.assertEqual(code, 1)
        self.assertIn("new finding", err)

    def test_fail_on_new_passes_when_no_new(self):
        with tempfile.TemporaryDirectory() as folder:
            b = self.write(folder, "before.json", BEFORE)
            # after == solo findings gia' presenti in before
            a = self.write(folder, "after.json", report(85, "Critical", BEFORE["findings"][:2]))
            code, _out, _err = self.run_main([b, a, "--fail-on-new"])
        self.assertEqual(code, 0)

    def test_unreadable_file(self):
        code, _out, err = self.run_main(["/nope.json", "/nope2.json"])
        self.assertEqual(code, 2)
        self.assertIn("Error:", err)


class MalformedInputTests(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = compare.main(argv, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def write(self, folder, name, data):
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return path

    def test_invalid_reports_are_refused(self):
        # SCL-01: un report incompleto non deve passare per "tutto corretto"
        no_errors, no_services, no_score = (report(0, "Clean", []) for _ in range(3))
        del no_errors["errors"], no_services["services"], no_score["risk_score"]
        bad = [{}, None, [1, 2], "text", {"findings": None}, {"findings": "x"}, no_errors, no_services, no_score,
               report(0, "Clean", None), report(0, "Clean", ["junk"]), report(0, "Clean", [{}]),
               report(0, "Clean", [finding("s3", "b", "low", 7)]), report(0, "Clean", [], services=[]),
               report("0", "Clean", []), report(True, "Clean", []), report(float("nan"), "Clean", []),
               report(-1, "Clean", []), report(101, "Clean", []), report(0, "Clean", [], errors=None)]
        with tempfile.TemporaryDirectory() as folder:
            before, md = self.write(folder, "before.json", BEFORE), os.path.join(folder, "diff.md")
            for data in bad:
                for pair in ((before, "x"), ("x", before)):
                    with self.subTest(data=data, order=pair):
                        path = self.write(folder, "x.json", data)
                        argv = [path if p == "x" else p for p in pair]
                        code, out, err = self.run_main([*argv, "--markdown", md])
                        self.assertEqual((code, out), (2, ""))
                        self.assertIn("is not a complete aws-security-audit JSON report", err)
                        self.assertFalse(os.path.exists(md))

    def test_truncated_json(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "x.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('{"findings": [')
            self.assertEqual(self.run_main([path, path])[0], 2)

    def test_complete_and_empty_report_is_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            code, out, _err = self.run_main([self.write(folder, "b.json", BEFORE),
                                             self.write(folder, "a.json", report(0, "Clean", []))])
        self.assertEqual(code, 0)
        self.assertIn("Fixed:         3", out)

    def test_different_scope_is_not_comparable(self):
        base = {"account": "111122223333", "regions": ["eu-west-1"], "min_severity": "INFO"}
        with tempfile.TemporaryDirectory() as folder:
            before = self.write(folder, "b.json", report(100, "Critical", BEFORE["findings"], **base))
            for change in ({"account": "999988887777"}, {"services": ["s3"]}, {"regions": ["us-east-1"]},
                           {"min_severity": "HIGH"}):
                with self.subTest(change=change):
                    after = self.write(folder, "a.json", report(0, "Clean", [], **{**base, **change}))
                    code, out, err = self.run_main([before, after])
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn("cannot be compared", err)
                    self.assertIn(next(iter(change)), err)

    def test_older_report_without_regions_is_readable_but_proves_nothing(self):
        # il formato storico si legge ancora, ma non dice dove si e' cercato
        old = {k: v for k, v in BEFORE.items() if k not in ("regions", "min_severity")}
        with tempfile.TemporaryDirectory() as folder:
            path = self.write(folder, "b.json", old)
            code, out, err = self.run_main([path, path])
        self.assertEqual(code, 3)
        self.assertIn("Still present: 3", out)
        self.assertIn("regions, min_severity", err)

    def test_later_scan_with_errors_proves_nothing_fixed(self):
        after = report(0, "Clean", [], errors=["ec2:DescribeSecurityGroups in eu-west-1: AccessDenied"])
        with tempfile.TemporaryDirectory() as folder:
            md = os.path.join(folder, "diff.md")
            code, out, err = self.run_main([self.write(folder, "b.json", BEFORE),
                                            self.write(folder, "a.json", after), "--markdown", md])
            with open(md, encoding="utf-8") as handle:
                markdown = handle.read()
        self.assertEqual(code, 3)
        self.assertIn("Fixed:         0", out)
        self.assertIn("Not verified:  3", out)
        self.assertIn("## Not verified (3)", markdown)
        self.assertIn("1 check(s) failed", err)

    def test_same_title_twice_on_one_resource(self):
        # due porte aperte sullo stesso security group: chiuderne una e' una correzione, non zero
        ssh = dict(finding("ec2", "sg-1", "high", "Sensitive port open"), detail="TCP 22")
        rdp = dict(finding("ec2", "sg-1", "high", "Sensitive port open"), detail="TCP 3389")
        result = compare.compare(report(40, "x", [ssh, rdp]), report(20, "x", [rdp]))
        self.assertEqual([f["detail"] for f in result["fixed"]], ["TCP 22"])
        self.assertEqual([f["detail"] for f in result["still_present"]], ["TCP 3389"])
        # dettaglio che cambia da solo (l'eta' di una chiave): stesso finding
        old, new = (dict(finding("iam", "bob", "medium", "Old key"), detail=d) for d in ("91 days", "98 days"))
        result = compare.compare(report(5, "x", [old]), report(5, "x", [new]))
        self.assertEqual((len(result["fixed"]), len(result["still_present"]), len(result["new"])), (0, 1, 0))

    def test_unwritable_markdown(self):
        with tempfile.TemporaryDirectory() as folder:
            b = self.write(folder, "b.json", BEFORE)
            code, _out, err = self.run_main([b, b, "--markdown", os.path.join(folder, "nodir", "d.md")])
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)


class ControlCharacterTests(unittest.TestCase):
    def test_text_and_markdown_have_no_raw_control_characters(self):
        before = report(15, "Moderate", [finding("cloudtrail", "evil\x1b[2J", "high", "t\x07")])
        result = compare.compare(before, report(0, "Clean", []))
        for text in (compare.render_text(result), compare.render_markdown(result)):
            self.assertNotIn("\x1b", text)
            self.assertNotIn("\x07", text)
        self.assertNotRegex(compare.md_escape("[x](http://evil.example)"), r"(?<!\\)\]\(")      # niente "](" non neutralizzato


if __name__ == "__main__":
    unittest.main()
