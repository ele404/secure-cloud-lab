"""Seconda verifica dell'audit (SCL-03, SCL-04, SCL-05).

- SCL-03: se i due report non coprono lo stesso perimetro (una chiave di scope presente da un
  lato e assente dall'altro), un finding sparito non e' una correzione certa ma "non verificato".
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

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import ci_summary  # noqa: E402
import compare  # noqa: E402


def report(score, findings, **extra):
    base = {"risk_score": score, "risk_rating": "x", "findings": findings,
            "services": ["ec2"], "errors": []}
    base.update(extra)
    return base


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


class ScopeConsistencyTests(unittest.TestCase):
    def test_asymmetric_scope_makes_a_gone_finding_not_verified(self):
        before = report(10, [finding()], regions=["local"])   # ha regions
        after = report(0, [])                                  # non ha regions
        code, out, err = run_compare(before, after)
        self.assertEqual(code, 3)
        self.assertIn("Not verified", out)
        self.assertIn("Fixed:         0", out)
        self.assertIn("scope", err.lower())

    def test_symmetric_missing_scope_still_compares(self):
        # entrambi i report senza regions: coerenti, il confronto resta valido
        before = report(10, [finding()])
        after = report(0, [])
        code, out, _ = run_compare(before, after)
        self.assertEqual(code, 0)
        self.assertIn("Fixed:         1", out)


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
