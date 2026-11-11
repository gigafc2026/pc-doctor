"""Ekspor laporan pemindaian ke HTML dan JSON."""

from __future__ import annotations

import html
import json
import os
from datetime import datetime

from . import APP_NAME, APP_TAGLINE, __version__
from .theme import CATEGORY_LABELS

_SEV_COLOR = {
    "critical": "#c0392b",
    "warning": "#b9770e",
    "info": "#1f6f9c",
    "ok": "#1e8449",
}


def _esc(text) -> str:
    return html.escape(str(text if text is not None else ""))


def _system_rows(data: dict) -> list[tuple[str, str]]:
    sysdata = data.get("system") or {}
    os_info = sysdata.get("os") or {}
    computer = sysdata.get("computer") or {}
    cpu = sysdata.get("cpu") or {}
    disk = data.get("disk") or {}
    rows = [
        ("Windows", "%s (build %s)" % (os_info.get("caption", "-"), os_info.get("build", "-"))),
        ("Komputer", "%s %s" % (computer.get("vendor", "-"), computer.get("model", "-"))),
        ("CPU", "%s (%s core / %s thread)" % (cpu.get("name", "-"), cpu.get("cores", "-"), cpu.get("threads", "-"))),
        ("RAM", "%s GB terpasang, %s%% terpakai" % (computer.get("ram_total_gb", "-"), computer.get("ram_used_pct", "-"))),
        ("Uptime", "%s jam" % os_info.get("uptime_hours", "-")),
        ("Disk sistem", str(disk.get("boot_disk") or "-")),
        ("Power plan", str(sysdata.get("power_plan", "-")).split("(")[-1].rstrip(")") if sysdata.get("power_plan") else "-"),
        ("Fast Startup", "Aktif" if sysdata.get("fast_startup") == 1 else "Nonaktif"),
    ]
    return rows


def build_html(analysis, data: dict) -> str:
    counts = analysis.counts
    stamp = analysis.generated_at
    rows = "".join(
        "<tr><th>%s</th><td>%s</td></tr>" % (_esc(k), _esc(v)) for k, v in _system_rows(data)
    )

    parts: list[str] = []
    for finding in analysis.findings:
        color = _SEV_COLOR.get(finding.severity, "#555")
        label = {"critical": "KRITIS", "warning": "PERHATIAN", "info": "INFO", "ok": "BAIK"}[finding.severity]
        evidence = ""
        if finding.evidence:
            evidence = "<div class='block'><h4>Bukti</h4><ul>%s</ul></div>" % "".join(
                "<li><code>%s</code></li>" % _esc(e) for e in finding.evidence
            )
        cause = ""
        if finding.cause:
            cause = "<div class='block'><h4>Penyebab yang mungkin</h4><p>%s</p></div>" % _esc(finding.cause)
        steps = ""
        if finding.steps:
            steps = "<div class='block'><h4>Langkah solusi</h4><ol>%s</ol></div>" % "".join(
                "<li>%s</li>" % _esc(s) for s in finding.steps
            )
        meta = []
        if finding.count:
            meta.append("%d kejadian" % finding.count)
        if finding.last:
            meta.append("terakhir: %s" % finding.last)
        meta.append(CATEGORY_LABELS.get(finding.category, finding.category))
        parts.append(
            """
        <article class="finding">
          <div class="bar" style="background:%s"></div>
          <div class="content">
            <div class="head">
              <span class="badge" style="background:%s">%s</span>
              <span class="meta">%s</span>
            </div>
            <h3>%s</h3>
            <p class="summary">%s</p>
            %s%s%s
          </div>
        </article>""" % (
                color, color, label,
                _esc(" · ".join(meta)),
                _esc(finding.title),
                _esc(finding.summary),
                evidence, cause, steps,
            )
        )

    if not parts:
        parts.append("<p class='empty'>Tidak ada masalah yang terdeteksi pada pemindaian ini.</p>")

    return """<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Laporan %(app)s - %(stamp)s</title>
<style>
  :root { --ink:#1d2733; --muted:#5b6b7d; --line:#e2e8ef; --bg:#f6f8fb; }
  * { box-sizing: border-box; }
  body { margin:0; font-family:"Segoe UI",system-ui,sans-serif; color:var(--ink); background:var(--bg); }
  .wrap { max-width: 900px; margin: 0 auto; padding: 32px 24px 64px; }
  header { background:linear-gradient(135deg,#0f2027,#203a43 55%%,#2c5364); color:#fff;
           padding:28px 32px; border-radius:16px; }
  header h1 { margin:0 0 4px; font-size:23px; letter-spacing:.2px; }
  header p { margin:0; color:#c7d6e2; font-size:13px; }
  .score-row { display:flex; gap:16px; align-items:center; margin-top:22px; flex-wrap:wrap; }
  .score { background:rgba(255,255,255,.12); border:1px solid rgba(255,255,255,.22);
           border-radius:14px; padding:12px 20px; }
  .score b { font-size:32px; display:block; line-height:1; }
  .score span { font-size:11px; text-transform:uppercase; letter-spacing:1.2px; color:#d6e3ec; }
  .tally { display:flex; gap:10px; flex-wrap:wrap; font-size:13px; }
  .tally div { background:rgba(255,255,255,.1); border-radius:999px; padding:6px 12px; }
  section { margin-top:26px; }
  h2 { font-size:15px; text-transform:uppercase; letter-spacing:1.4px; color:var(--muted);
       border-bottom:1px solid var(--line); padding-bottom:8px; }
  table { width:100%%; border-collapse:collapse; background:#fff; border:1px solid var(--line);
          border-radius:12px; overflow:hidden; font-size:13.5px; }
  th, td { text-align:left; padding:9px 14px; border-bottom:1px solid var(--line); }
  tr:last-child th, tr:last-child td { border-bottom:none; }
  th { width:180px; color:var(--muted); font-weight:600; background:#fbfcfe; }
  .finding { display:flex; background:#fff; border:1px solid var(--line); border-radius:12px;
             margin-bottom:14px; overflow:hidden; }
  .bar { width:5px; flex:0 0 5px; }
  .content { padding:16px 20px; flex:1; }
  .head { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }
  .badge { color:#fff; font-size:10.5px; font-weight:700; letter-spacing:1.1px;
           padding:3px 9px; border-radius:999px; }
  .meta { font-size:12px; color:var(--muted); }
  .finding h3 { margin:10px 0 4px; font-size:16.5px; }
  .summary { margin:0; color:#3c4a5a; font-size:14px; line-height:1.55; }
  .block { margin-top:14px; }
  .block h4 { margin:0 0 6px; font-size:12px; text-transform:uppercase; letter-spacing:1px; color:var(--muted); }
  .block ul, .block ol { margin:0; padding-left:20px; }
  .block li { margin:4px 0; font-size:13.5px; line-height:1.5; }
  .block p { margin:0; font-size:13.5px; line-height:1.6; color:#33414f; }
  code { font-family:Consolas,monospace; font-size:12px; background:#f1f5f9;
         border:1px solid #e6edf4; border-radius:5px; padding:2px 6px; word-break:break-all; }
  .empty { color:var(--muted); font-size:14px; }
  footer { margin-top:34px; font-size:12px; color:var(--muted); line-height:1.6;
           border-top:1px solid var(--line); padding-top:14px; }
  @media print {
    body { background:#fff; }
    .wrap { max-width:none; padding:0; }
    header { border-radius:0; }
    .finding { break-inside: avoid; }
    h2 { break-after: avoid; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>%(app)s — Laporan Diagnostik</h1>
    <p>%(tagline)s · %(stamp)s</p>
    <div class="score-row">
      <div class="score"><b>%(score)s</b><span>Skor kesehatan</span></div>
      <div class="tally">
        <div>%(crit)s kritis</div>
        <div>%(warn)s perhatian</div>
        <div>%(info)s info</div>
        <div>%(ok)s baik</div>
      </div>
    </div>
  </header>

  <section>
    <h2>Ringkasan sistem</h2>
    <table>%(rows)s</table>
  </section>

  <section>
    <h2>Temuan &amp; solusi</h2>
    %(cards)s
  </section>

  <footer>
    <p><strong>%(app)s v%(version)s</strong> — %(admin)s. Laporan ini dibuat otomatis dari Event Log,
    WMI/CIM, status SMART, dan konfigurasi Windows.</p>
    <p>Beberapa penyebab (mis. RAM rusak, PSU lemah, atau suhu tinggi) tidak bisa dipastikan hanya dari
    perangkat lunak. Bila masalah berulang setelah semua langkah dijalankan, lakukan pemeriksaan
    hardware bertahap.</p>
  </footer>
</div>
</body>
</html>
""" % {
        "app": _esc(APP_NAME),
        "tagline": _esc(APP_TAGLINE),
        "stamp": _esc(stamp),
        "score": analysis.score,
        "crit": counts.get("critical", 0),
        "warn": counts.get("warning", 0),
        "info": counts.get("info", 0),
        "ok": counts.get("ok", 0),
        "rows": rows,
        "cards": "".join(parts),
        "version": _esc(__version__),
        "admin": "dijalankan sebagai administrator" if analysis.admin else "dijalankan tanpa hak administrator",
    }


def build_json(analysis, data: dict) -> str:
    payload = {
        "app": APP_NAME,
        "version": __version__,
        "generated_at": analysis.generated_at,
        "admin": analysis.admin,
        "score": analysis.score,
        "grade": analysis.grade,
        "counts": analysis.counts,
        "findings": [f.to_dict() for f in analysis.findings],
        "raw": data,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def save_report(analysis, data: dict, path: str) -> tuple[str, str]:
    """Simpan HTML + JSON berdampingan. Kembalikan (path_html, path_json)."""
    base, _ext = os.path.splitext(path)
    html_path = base + ".html"
    json_path = base + ".json"
    os.makedirs(os.path.dirname(os.path.abspath(html_path)) or ".", exist_ok=True)
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(build_html(analysis, data))
    with open(json_path, "w", encoding="utf-8") as fh:
        fh.write(build_json(analysis, data))
    return html_path, json_path


def default_report_name() -> str:
    return "Laporan-PCDoctor-%s" % datetime.now().strftime("%Y%m%d-%H%M")


def summary_text(analysis) -> str:
    lines = [
        "%s — %s" % (APP_NAME, analysis.generated_at),
        "Skor kesehatan: %d/100 (%s)" % (analysis.score, analysis.grade),
        "Kritis: %d · Perhatian: %d · Info: %d"
        % (
            analysis.counts.get("critical", 0),
            analysis.counts.get("warning", 0),
            analysis.counts.get("info", 0),
        ),
        "",
    ]
    for finding in analysis.findings:
        if finding.severity == "ok":
            continue
        lines.append("[%s] %s" % (finding.severity.upper(), finding.title))
        if finding.summary:
            lines.append("  " + finding.summary)
        for step in finding.steps[:3]:
            lines.append("  - " + step)
        lines.append("")
    return "\n".join(lines).strip()
