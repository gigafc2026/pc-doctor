"""Mode baris perintah: python app.py --cli [--json hasil.json]"""

from __future__ import annotations

import argparse
import time

from . import APP_NAME, __version__, actions, checks
from . import analyze as analyze_mod
from . import report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="PCDoctor",
        description="Pindai error, bug, dan penyebab hang pada Windows.",
    )
    parser.add_argument("--cli", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--json", metavar="FILE", help="simpan laporan JSON ke FILE")
    parser.add_argument("--quiet", action="store_true", help="tanpa progres")
    parser.add_argument("--only", metavar="KEYS",
                        help="hanya pemeriksaan tertentu, dipisah koma")
    args = parser.parse_args(argv)

    selected = list(checks.CHECKS)
    if args.only:
        wanted = {k.strip() for k in args.only.split(",") if k.strip()}
        selected = [c for c in checks.CHECKS if c["key"] in wanted] or selected

    print("%s v%s — memindai..." % (APP_NAME, __version__))
    data = {}
    for chk in selected:
        if not args.quiet:
            print("  %-38s" % chk["label"], end="", flush=True)
        started = time.time()
        try:
            result = chk["fn"]()
        except Exception as exc:  # noqa: BLE001
            result = {"__error__": str(exc)}
        data[chk["key"]] = result
        if not args.quiet:
            note = result.get("__error__") if isinstance(result, dict) else None
            print(" %5.1fs%s" % (time.time() - started,
                                 ("  ! " + str(note)[:90]) if note else ""))

    analysis = analyze_mod.analyze(data, admin=actions.is_admin())
    print("")
    print("Skor kesehatan: %d/100 (%s)" % (analysis.score, analysis.grade))
    print("Kritis %d · Perhatian %d · Info %d · Baik %d" % (
        analysis.counts["critical"], analysis.counts["warning"],
        analysis.counts["info"], analysis.counts["ok"]))
    print("")
    for finding in analysis.findings:
        if finding.severity == "ok":
            continue
        print("[%s] %s" % (finding.severity.upper(), finding.title))
        if finding.summary:
            print("   " + finding.summary)
        for step in finding.steps[:4]:
            print("   - " + step)
        print("")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(report.build_json(analysis, data))
        print("Laporan JSON disimpan: " + args.json)
    return 0
