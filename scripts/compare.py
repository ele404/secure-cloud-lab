#!/usr/bin/env python3
"""
compare.py - Confronta due report di aws-security-audit (prima e dopo).

Mostra che cosa e' stato corretto, che cosa resta e che cosa e' comparso di nuovo,
e come e' cambiato il punteggio di rischio. E' il cuore del capstone: dimostra che
le correzioni hanno davvero abbassato il rischio, con i numeri.

Uso:
  python3 compare.py before.json after.json
  python3 compare.py before.json after.json --markdown diff.md
"""

import argparse
import json
import re
import sys

SEVERITIES = ["critical", "high", "medium", "low", "info"]


def load(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    # Deve essere un report di aws-security-audit: un oggetto con una lista "findings".
    if not isinstance(data, dict) or not isinstance(data.get("findings", []), list):
        raise ValueError(f"{path} is not an aws-security-audit JSON report")
    return data


def term_safe(text, keep_newlines=False):
    """
    Testo arrivato dal bersaglio, reso innocuo per il terminale e per i file di testo.
    I caratteri di controllo diventano visibili (ESC -> \\x1b): una sequenza ANSI in un
    banner potrebbe cancellare lo schermo, cambiare il titolo della finestra o nascondere
    righe dell'output, e un "a capo" potrebbe falsificare una riga.
    """
    out = []
    for ch in str(text):
        if ch.isprintable() or (keep_newlines and ch in "\n\t"):
            out.append(ch)
        else:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    return "".join(out)


def finding_key(finding):
    """Identifica un finding in modo stabile fra due scansioni."""
    return (finding.get("service", ""), finding.get("region", "global"),
            finding.get("resource", ""), finding.get("title", ""))


def index(report):
    return {finding_key(f): f for f in report.get("findings", []) if isinstance(f, dict)}


def compare(before, after):
    before_idx, after_idx = index(before), index(after)
    before_keys, after_keys = set(before_idx), set(after_idx)

    fixed = [before_idx[k] for k in sorted(before_keys - after_keys)]
    still = [after_idx[k] for k in sorted(before_keys & after_keys)]
    new = [after_idx[k] for k in sorted(after_keys - before_keys)]
    return {
        "before_score": before.get("risk_score", 0),
        "after_score": after.get("risk_score", 0),
        "before_rating": before.get("risk_rating", "?"),
        "after_rating": after.get("risk_rating", "?"),
        "fixed": fixed, "still_present": still, "new": new,
    }


def severity_counts(findings):
    counts = {s: 0 for s in SEVERITIES}
    for finding in findings:
        sev = str(finding.get("severity", "info")).lower()
        if sev in counts:
            counts[sev] += 1
    return counts


def render_text(result):
    lines = []
    delta = result["after_score"] - result["before_score"]
    lines.append(f"Risk score: {result['before_score']} ({result['before_rating']}) "
                 f"-> {result['after_score']} ({result['after_rating']})  "
                 f"[{'+' if delta >= 0 else ''}{delta}]")
    lines.append("")
    lines.append(f"Fixed:         {len(result['fixed'])}")
    lines.append(f"Still present: {len(result['still_present'])}")
    lines.append(f"New:           {len(result['new'])}")

    for label, findings in (("FIXED", result["fixed"]), ("STILL PRESENT", result["still_present"]),
                            ("NEW", result["new"])):
        if findings:
            lines.append("")
            lines.append(f"== {label} ==")
            for f in findings:
                sev = str(f.get("severity", "?")).upper()
                where = f.get("service", "?")
                if f.get("region", "global") != "global":
                    where += "/" + f["region"]
                lines.append(f"  [{sev:<8}] {term_safe(where)} {term_safe(f.get('resource', '?'))}: "
                             f"{term_safe(f.get('title', '?'))}")
    return "\n".join(lines) + "\n"


def md_escape(text):
    text = term_safe(str(text).replace("\r", " ").replace("\n", " "))
    return re.sub(r"([\\`*_\[\]<>!|])", r"\\\1", text).strip()


def render_markdown(result):
    delta = result["after_score"] - result["before_score"]
    lines = ["# Security audit: before vs after", "",
             f"**Risk score:** {result['before_score']} ({result['before_rating']}) "
             f"-> **{result['after_score']} ({result['after_rating']})**  "
             f"({'+' if delta >= 0 else ''}{delta})", "",
             f"- Fixed: {len(result['fixed'])}",
             f"- Still present: {len(result['still_present'])}",
             f"- New: {len(result['new'])}", ""]
    for label, findings in (("Fixed", result["fixed"]), ("Still present", result["still_present"]),
                            ("New", result["new"])):
        lines += [f"## {label} ({len(findings)})", ""]
        if findings:
            lines += ["| Severity | Service | Resource | Finding |", "|---|---|---|---|"]
            for f in findings:
                where = f.get("service", "?")
                if f.get("region", "global") != "global":
                    where += "/" + f["region"]
                lines.append(f"| {md_escape(f.get('severity', '?'))} | {md_escape(where)} | "
                             f"{md_escape(f.get('resource', '?'))} | {md_escape(f.get('title', '?'))} |")
        else:
            lines.append("_none_")
        lines.append("")
    return "\n".join(lines) + "\n"


def build_parser():
    parser = argparse.ArgumentParser(description="Compare two aws-security-audit JSON reports.")
    parser.add_argument("before", help="the earlier report (JSON)")
    parser.add_argument("after", help="the later report (JSON)")
    parser.add_argument("--markdown", metavar="FILE", help="also write a Markdown diff")
    parser.add_argument("--fail-on-new", action="store_true",
                        help="exit non-zero if any new finding appeared (useful in CI)")
    return parser


def main(argv=None, out=sys.stdout, err=sys.stderr):
    """Codici di uscita: 0 ok, 2 file illeggibile, 1 nuovi findings con --fail-on-new."""
    args = build_parser().parse_args(argv)
    try:
        before, after = load(args.before), load(args.after)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=err)
        return 2

    result = compare(before, after)
    out.write(render_text(result))
    if args.markdown:
        try:
            with open(args.markdown, "w", encoding="utf-8") as handle:
                handle.write(render_markdown(result))
        except OSError as exc:
            print(f"Error: cannot write {args.markdown}: {exc}", file=err)
            return 2
        print(f"[*] Markdown diff written to {args.markdown}", file=err)

    if args.fail_on_new and result["new"]:
        print(f"[!] {len(result['new'])} new finding(s) appeared.", file=err)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
