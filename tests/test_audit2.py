"""Verifiche dell'audit (SCL-03, SCL-04, SCL-05, SEC-01, SEC-02).

- SEC-01: --markdown non deve mai sovrascrivere uno dei due report, comunque sia scritto il percorso.
- SCL-03 e SEC-02: se manca un pezzo di perimetro, in uno dei due report o in tutti e due, un
  finding sparito non e' una correzione certa ma "non verificato".
- SCL-04: un finding con region non testuale o severity sconosciuta viene rifiutato al
  caricamento, senza TypeError e senza conteggi incoerenti.
- SCL-05: ci_summary --strict segnala con un codice distinto un audit incompleto (errori nel
  report), cosi' una CI verde non implica copertura completa.
"""

import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import ci_summary  # noqa: E402
import compare  # noqa: E402


def report(score, findings, **extra):
    base = {"risk_score": score, "risk_rating": "x", "findings": findings,
            "account": "fake", "services": ["ec2"], "regions": ["local"], "min_severity": "INFO", "errors": []}
    base.update(extra)
    return base


def without(data, *fields):
    return {k: v for k, v in data.items() if k not in fields}


def finding(severity="high", region="global"):
    return {"service": "ec2", "resource": "r", "severity": severity, "title": "t", "region": region}


def run_compare(before, after, *flags):
    with tempfile.TemporaryDirectory() as folder:
        paths = []
        for name, data in (("b.json", before), ("a.json", after)):
            p = os.path.join(folder, name)
            with open(p, "w", encoding="utf-8") as handle:
                json.dump(data, handle)
            paths.append(p)
        out, err = io.StringIO(), io.StringIO()
        code = compare.main([*paths, *flags], out=out, err=err)
        return code, out.getvalue(), err.getvalue()


def run_summary(data, *flags):
    with tempfile.TemporaryDirectory() as folder:
        p = os.path.join(folder, "r.json")
        with open(p, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        out, err = io.StringIO(), io.StringIO()
        code = ci_summary.main([*flags, p], out=out, err=err)
        return code, out.getvalue(), err.getvalue()


class ScopeTests(unittest.TestCase):
    BEFORE, AFTER = report(10, [finding()]), report(0, [])

    def check_not_verified(self, before, after, field):
        code, out, err = run_compare(before, after)
        self.assertEqual(code, 3)
        self.assertIn("Fixed:         0", out)
        self.assertIn("Not verified:  1", out)
        self.assertIn(field, out)               # la causa sta nel risultato, non solo su stderr
        self.assertIn("scope", err.lower())

    def test_complete_and_equal_scope_proves_the_fix(self):
        code, out, err = run_compare(self.BEFORE, self.AFTER)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Fixed:         1", out)
        self.assertNotIn("Not verified", out)

    def test_scope_missing_on_either_or_both_sides_proves_nothing(self):
        for field in ("account", "regions", "min_severity"):
            for old, new in ((True, False), (False, True), (True, True)):
                with self.subTest(field=field, missing_before=old, missing_after=new):
                    self.check_not_verified(without(self.BEFORE, field) if old else self.BEFORE,
                                            without(self.AFTER, field) if new else self.AFTER, field)

    def test_empty_values_are_missing_values(self):
        # "unknown" e' cio' che scrive aws-security-audit quando non sa l'account (log CloudTrail)
        for field, value in (("account", ""), ("account", "unknown"), ("regions", []), ("min_severity", "")):
            with self.subTest(field=field, value=value):
                self.check_not_verified({**self.BEFORE, field: value}, {**self.AFTER, field: value}, field)

    def test_no_regions_is_fine_when_nothing_regional_was_checked(self):
        only_iam = {"services": ["iam"], "regions": []}
        code, out, _ = run_compare({**self.BEFORE, **only_iam}, {**self.AFTER, **only_iam})
        self.assertEqual(code, 0)
        self.assertIn("Fixed:         1", out)

    def test_incomplete_first_scan_keeps_fixes_but_doubts_what_is_new(self):
        before = report(10, [finding()], errors=["s3: AccessDenied"])
        after = report(10, [dict(finding(), title="other")])
        code, out, _ = run_compare(before, after)
        self.assertEqual(code, 3)
        self.assertIn("Fixed:         1", out)
        self.assertIn("may have been there already", out)

    def test_markdown_gives_the_real_reason(self):
        old = [without(r, "regions") for r in (self.BEFORE, self.AFTER)]
        markdown = compare.render_markdown(compare.compare(*old))
        self.assertIn("## Not verified (1)", markdown)
        self.assertIn("regions", markdown)
        self.assertNotIn("had errors", markdown)
        failed = compare.render_markdown(compare.compare(self.BEFORE, report(0, [], errors=["x"])))
        self.assertIn("the later scan had errors", failed)


class MarkdownOutputTests(unittest.TestCase):
    """SEC-01: scrivere il diff non deve costare un report."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = os.path.realpath(temporary.name)
        self.before, self.after = self.path("before.json"), self.path("after.json")
        for path, data in ((self.before, report(10, [finding()])), (self.after, report(0, []))):
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(data, handle)

    def path(self, *names):
        return os.path.join(self.folder, *names)

    def read(self, path):
        with open(path, "rb") as handle:
            return handle.read()

    def run_markdown(self, target):
        out, err = io.StringIO(), io.StringIO()
        return compare.main([self.before, self.after, "--markdown", target], out=out, err=err), err.getvalue()

    def test_an_input_is_never_the_output(self):
        os.mkdir(self.path("sub"))
        aliases = [self.before, self.after, self.path("sub", "..", "before.json"), os.path.relpath(self.after)]
        for make, name in ((os.symlink, "symlink.md"), (os.link, "hardlink.md")):
            try:
                make(self.before, self.path(name))
            except (OSError, NotImplementedError):
                continue                        # la piattaforma non li permette
            aliases.append(self.path(name))
        originals = self.read(self.before), self.read(self.after)
        for target in aliases:
            with self.subTest(target=target):
                code, err = self.run_markdown(target)
                self.assertEqual(code, 2)
                self.assertIn("refusing to overwrite", err)
                self.assertEqual((self.read(self.before), self.read(self.after)), originals)

    def test_a_folder_is_not_an_output(self):
        os.mkdir(self.path("diff.md"))
        self.assertEqual(self.run_markdown(self.path("diff.md"))[0], 2)

    def test_replacing_an_old_diff_is_said(self):
        target = self.path("diff.md")
        self.assertNotIn("replacing", self.run_markdown(target)[1])
        code, err = self.run_markdown(target)
        self.assertEqual(code, 0)
        self.assertIn("replacing", err)

    def test_failed_write_keeps_the_old_diff_and_leaves_no_temporary(self):
        target = self.path("diff.md")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("old diff")
        files = sorted(os.listdir(self.folder))
        with mock.patch.object(compare.os, "replace", side_effect=OSError("disk full")):
            code, err = self.run_markdown(target)
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)
        self.assertEqual(self.read(target), b"old diff")
        self.assertEqual(sorted(os.listdir(self.folder)), files)

    @unittest.skipUnless(os.name == "posix", "file modes are POSIX-only")
    def test_diff_is_private(self):
        old = os.umask(0)
        try:
            self.run_markdown(self.path("diff.md"))
        finally:
            os.umask(old)
        self.assertEqual(os.stat(self.path("diff.md")).st_mode & 0o777, 0o600)


class FieldValidationTests(unittest.TestCase):
    def test_null_region_is_refused_without_crashing(self):
        code, out, err = run_compare(report(10, []), report(10, [finding(region=None)]))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("is not a complete", err)

    def test_unknown_severity_is_refused(self):
        code, _out, err = run_compare(report(10, []), report(10, [finding(severity="typo")]))
        self.assertEqual(code, 2)
        self.assertIn("is not a complete", err)

    def test_uppercase_severity_is_accepted(self):
        code, _out, _err = run_compare(report(10, []), report(10, [finding(severity="HIGH")]))
        self.assertEqual(code, 0)

    def test_ci_summary_refuses_unknown_severity(self):
        # prima mostrava zero in tutte le gravita' pur avendo un finding
        code, out, _err = run_summary(report(5, [finding(severity="typo")]))
        self.assertEqual(code, 2)


class CiStrictTests(unittest.TestCase):
    def test_strict_flags_an_incomplete_report(self):
        incomplete = report(5, [finding()], errors=["ec2:Describe... AccessDenied"])
        self.assertEqual(run_summary(incomplete, "--strict")[0], 3)
        self.assertEqual(run_summary(incomplete)[0], 0)        # default invariato

    def test_strict_passes_a_complete_report(self):
        self.assertEqual(run_summary(report(5, [finding()]), "--strict")[0], 0)


if __name__ == "__main__":
    unittest.main()
