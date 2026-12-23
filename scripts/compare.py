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
import os
import re
import sys
import tempfile
from collections import defaultdict

SEVERITIES = ["critical", "high", "medium", "low", "info"]


def problem(data):
    """Che cosa manca perche' data sia un report intero, o None. Un report senza findings e
    uno senza la chiave "findings" sono cose opposte: il primo dice "pulito", il secondo non
    dice niente, e trattarli allo stesso modo farebbe sembrare corretto tutto."""
    if not isinstance(data, dict):
        return "it is not a JSON object"
    findings = data.get("findings")
    if not isinstance(findings, list):
        return "no list of findings"
    for number, item in enumerate(findings, 1):
        if not isinstance(item, dict) or not all(
                isinstance(item.get(k), str) and item[k] for k in ("service", "resource", "severity", "title")):
            return f"finding {number} has no service, resource, severity or title"
        # severity deve essere una gravita' nota (maiuscole accettate); una "typo" non deve
        # passare e poi sparire dai conteggi
        if item["severity"].lower() not in SEVERITIES:
            return f"finding {number} has an unknown severity '{item['severity']}'"
        # region, se presente, deve essere testuale: un valore nullo o numerico mandava in
        # errore la stampa
        if "region" in item and not isinstance(item["region"], str):
            return f"finding {number} has a non-text region"
    score = data.get("risk_score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 100:
        return "no risk_score between 0 and 100"
    # servizi controllati e controlli falliti: senza, non si sa se la scansione e' completa
    if not isinstance(data.get("services"), list) or not data["services"]:
        return "no list of the services checked"
    if not isinstance(data.get("errors"), list):
        return "no list of the checks that failed"
    return None


def load(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    reason = problem(data)
    if reason:
        raise ValueError(f"{path} is not a complete aws-security-audit JSON report: {reason}")
    return data


SCOPE_FIELDS = ("account", "services", "regions", "min_severity")


def _comparable(value):
    return sorted(map(str, value)) if isinstance(value, list) else str(value)


def scope_missing(report, field):
    """True se il report non dice con che perimetro ha lavorato: chiave assente o vuota."""
    value = report.get(field)
    if field == "regions" and value == []:
        # aws-security-audit scrive una lista vuota quando non controlla niente di regionale
        return "ec2" in report["services"]
    # "unknown" e' l'account scritto quando non lo si conosce (analisi dei log CloudTrail)
    return value in (None, "", []) or (field == "account" and value == "unknown")


def scope_problems(before, after):
    """(campi diversi, campi che almeno uno dei due non riporta). Con uno scope diverso un finding
    sparisce perche' non e' stato cercato, non perche' e' stato corretto; se lo scope manca,
    anche da tutti e due i lati, non si puo' sapere quale dei due casi sia."""
    different, unknown = [], []
    for field in SCOPE_FIELDS:
        if scope_missing(before, field) or scope_missing(after, field):
            unknown.append(field)
        elif _comparable(before[field]) != _comparable(after[field]):
            different.append(field)
    return different, unknown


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
    """Findings raggruppati per chiave: la stessa risorsa puo' averne due con lo stesso
    titolo (due porte aperte sullo stesso security group)."""
    groups = defaultdict(list)
    for finding in report["findings"]:
        groups[finding_key(finding)].append(finding)
    return groups


def compare(before, after):
    before_idx, after_idx = index(before), index(after)
    gone, still, new = [], [], []
    for key in sorted(set(before_idx) | set(after_idx)):
        old, now = list(before_idx.get(key, [])), list(after_idx.get(key, []))
        # prima quelli identici, poi quelli con il solo dettaglio cambiato (l'eta' di una chiave)
        for same_detail in (True, False):
            for item in list(now):
                match = next((o for o in old if not same_detail or o.get("detail") == item.get("detail")), None)
                if match is not None:
                    old.remove(match)
                    now.remove(item)
                    still.append(item)
        gone += old
        new += now
    # se la seconda scansione ha avuto errori, o non si sa se il perimetro e' lo stesso,
    # "non c'e' piu'" non vuol dire "corretto"
    reasons = []
    if after["errors"]:
        reasons.append("the later scan had errors")
    unknown = scope_problems(before, after)[1]
    if unknown:
        reasons.append(f"the reports do not both record their scope ({', '.join(unknown)})")
    fixed, not_verified = ([], gone) if reasons else (gone, [])
    return {
        "before_score": before["risk_score"],
        "after_score": after["risk_score"],
        "before_rating": before.get("risk_rating", "?"),
        "after_rating": after.get("risk_rating", "?"),
        "fixed": fixed, "still_present": still, "new": new, "not_verified": not_verified,
        "reasons": reasons,
        # al contrario, cio' che la prima scansione ha saltato puo' sembrare nuovo
        "first_incomplete": bool(before["errors"]),
    }


def severity_counts(findings):
    counts = {s: 0 for s in SEVERITIES}
    for finding in findings:
        sev = str(finding.get("severity", "info")).lower()
        if sev in counts:
            counts[sev] += 1
    return counts


def notes(result):
    """Perche' il confronto non prova tutto, con la causa vera."""
    lines = []
    if result["reasons"]:
        lines.append(f"Nothing can be called fixed: {' and '.join(result['reasons'])}.")
    if result["first_incomplete"]:
        lines.append("The earlier scan had errors: what looks new may have been there already.")
    return lines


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
    if result["not_verified"]:
        lines.append(f"Not verified:  {len(result['not_verified'])}")
    lines += [""] * bool(result["reasons"] or result["first_incomplete"]) + notes(result)

    for label, findings in (("FIXED", result["fixed"]), ("STILL PRESENT", result["still_present"]),
                            ("NEW", result["new"]), ("NOT VERIFIED", result["not_verified"])):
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
    for note in notes(result):
        lines += [note, ""]
    sections = [("Fixed", result["fixed"]), ("Still present", result["still_present"]), ("New", result["new"])]
    if result["not_verified"]:
        lines.insert(lines.index(f"- New: {len(result['new'])}") + 1, f"- Not verified: {len(result['not_verified'])}")
        sections.append(("Not verified", result["not_verified"]))
    for label, findings in sections:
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


def same_file(one, other):
    """Lo stesso file, anche se scritto in un altro modo o raggiunto da un link."""
    try:
        return os.path.samefile(one, other)
    except OSError:
        return os.path.realpath(one) == os.path.realpath(other)


def write_private(path, text):
    """Scrive in un file temporaneo accanto (0600, il diff nomina risorse vere) e lo mette al
    posto solo quando e' completo: se qualcosa va storto resta il file di prima."""
    handle, temporary = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".compare-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(text)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def build_parser():
    parser = argparse.ArgumentParser(description="Compare two aws-security-audit JSON reports.")
    parser.add_argument("before", help="the earlier report (JSON)")
    parser.add_argument("after", help="the later report (JSON)")
    parser.add_argument("--markdown", metavar="FILE", help="also write a Markdown diff")
    parser.add_argument("--fail-on-new", action="store_true",
                        help="exit non-zero if any new finding appeared (useful in CI)")
    return parser


def main(argv=None, out=sys.stdout, err=sys.stderr):
    """Codici di uscita: 0 ok, 1 nuovi findings con --fail-on-new, 2 report illeggibile,
    incompleto o non confrontabile, oppure --markdown che non si puo' scrivere, 3 audit incompleto
    (errori in uno dei due report o perimetro non dichiarato): non tutto e' verificabile."""
    args = build_parser().parse_args(argv)
    if args.markdown and any(same_file(args.markdown, name) for name in (args.before, args.after)):
        print(f"Error: refusing to overwrite {args.markdown}: it is one of the two reports", file=err)
        return 2
    try:
        before, after = load(args.before), load(args.after)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=err)
        return 2

    different, unknown = scope_problems(before, after)
    if different:
        print(f"Error: the two reports cannot be compared: different {', '.join(different)}", file=err)
        return 2
    if unknown:
        print(f"[!] The reports do not both record their scope ({', '.join(unknown)}): "
              f"nothing can be called fixed.", file=err)
    for name, data in ((args.before, before), (args.after, after)):
        if data["errors"]:
            print(f"[!] {name}: {len(data['errors'])} check(s) failed, so findings may be missing.", file=err)

    result = compare(before, after)
    out.write(render_text(result))
    if args.markdown:
        if os.path.isfile(args.markdown):
            print(f"[*] {args.markdown} exists: replacing it", file=err)
        try:
            write_private(args.markdown, render_markdown(result))
        except OSError as exc:
            print(f"Error: cannot write {args.markdown}: {exc}", file=err)
            return 2
        print(f"[*] Markdown diff written to {args.markdown}", file=err)

    if args.fail_on_new and result["new"]:
        print(f"[!] {len(result['new'])} new finding(s) appeared.", file=err)
        return 1
    return 3 if (result["reasons"] or result["first_incomplete"]) else 0


if __name__ == "__main__":
    sys.exit(main())
