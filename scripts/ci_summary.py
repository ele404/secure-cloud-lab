#!/usr/bin/env python3
"""
ci_summary.py - Riassunto di un report di aws-security-audit adatto a un log pubblico.

I log di GitHub Actions di un repo pubblico li legge chiunque: qui escono solo il punteggio e
i conteggi, mai account, risorse o dettagli. Serve anche da controllo: se il report manca o e'
incompleto esce con 2, cosi' un audit interrotto non passa per riuscito.

Uso: python3 scripts/ci_summary.py audit-report.json
"""

import sys

import compare


def main(argv=None, out=sys.stdout, err=sys.stderr):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("Usage: ci_summary.py REPORT.json", file=err)
        return 2
    try:
        report = compare.load(argv[0])
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=err)
        return 2
    counts = compare.severity_counts(report["findings"])
    print(f"Risk score: {report['risk_score']}/100", file=out)
    print("Findings: " + ", ".join(f"{name} {counts[name]}" for name in compare.SEVERITIES), file=out)
    print(f"Checks that could not run: {len(report['errors'])}", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
