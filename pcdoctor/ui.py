"""Antarmuka PC Doctor (tkinter, tema gelap)."""

from __future__ import annotations

import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import APP_NAME, APP_TAGLINE, __version__, actions, checks, ps, report
from . import analyze as analyze_mod
from .theme import (C, CATEGORY_LABELS, CATEGORY_ORDER, SEVERITY, dark_titlebar,
                    font, mono, setup_ttk)

FAMILY = "Segoe UI"


# --------------------------------------------------------------------- widgets
def button(parent, text, command, variant="ghost", size=9, bold=False, padx=12, pady=6):
    palette = {
        "primary": (C.ACCENT, "#ffffff", C.ACCENT_HOVER),
        "ghost": (C.CARD_ALT, C.TEXT, "#22303f"),
        "quiet": (C.PANEL, C.MUTED, C.CARD),
        "danger": (C.CRITICAL_DIM, C.CRITICAL, "#4a2029"),
        "link": (C.CARD, C.ACCENT, C.CARD_ALT),
    }
    bg, fg, hover = palette.get(variant, palette["ghost"])
    return tk.Button(
        parent, text=text, command=command, bg=bg, fg=fg,
        activebackground=hover, activeforeground=fg, relief="flat", bd=0,
        highlightthickness=0, takefocus=0, cursor="hand2",
        font=(FAMILY, size, "bold" if bold else "normal"), padx=padx, pady=pady,
    )


class ScrollArea(tk.Frame):
    def __init__(self, master, bg=C.BG):
        super().__init__(master, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        self.bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview,
                                 style="Dark.Vertical.TScrollbar")
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.bar.pack(side="right", fill="y")
        self.inner.bind("<Configure>", self._sync)
        self.canvas.bind("<Configure>", self._resize)
        self.canvas.bind("<Enter>", lambda _e: self.bind_all("<MouseWheel>", self._wheel))
        self.canvas.bind("<Leave>", lambda _e: self.unbind_all("<MouseWheel>"))

    def _sync(self, _event=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _resize(self, event):
        self.canvas.itemconfigure(self._win, width=event.width)

    def _wheel(self, event):
        self.canvas.yview_scroll(int(-event.delta / 120), "units")

    def clear(self):
        for child in self.inner.winfo_children():
            child.destroy()

    def to_top(self):
        self.canvas.yview_moveto(0)


class ProgressBar(tk.Frame):
    def __init__(self, master, height=4, bg=C.BORDER_SOFT, fill=C.ACCENT):
        super().__init__(master, bg=bg, height=height)
        self.pack_propagate(False)
        self._fill = tk.Frame(self, bg=fill)
        self._fill.place(x=0, y=0, relheight=1.0, relwidth=0.0)

    def set(self, value):
        value = max(0.0, min(100.0, float(value)))
        self._fill.place_configure(relwidth=value / 100.0)


class Gauge(tk.Canvas):
    def __init__(self, master, size=158, bg=C.CARD):
        super().__init__(master, width=size, height=size, bg=bg, highlightthickness=0)
        self.size = size
        self.draw(0)

    def draw(self, score):
        self.delete("all")
        pad = 13
        box = (pad, pad, self.size - pad, self.size - pad)
        self.create_oval(*box, outline=C.BORDER_SOFT, width=11)
        if score >= 85:
            color = C.OK
        elif score >= 70:
            color = C.INFO
        elif score >= 50:
            color = C.WARNING
        else:
            color = C.CRITICAL
        extent = -359.9 * max(0, min(100, score)) / 100
        if score > 0:
            self.create_arc(*box, start=90, extent=extent, style="arc", outline=color, width=11)
        mid = self.size / 2
        self.create_text(mid, mid - 12, text=str(score) if score else "—",
                         fill=C.TEXT, font=(FAMILY, 30, "bold"))
        self.create_text(mid, mid + 18, text="DARI 100", fill=C.DIM, font=(FAMILY, 7, "bold"))


class FindingCard(tk.Frame):
    def __init__(self, master, finding, on_action, on_copy=None):
        super().__init__(master, bg=C.CARD, highlightthickness=1,
                         highlightbackground=C.BORDER)
        self.finding = finding
        self.on_action = on_action
        self.on_copy = on_copy
        self.expanded = False
        self.details = None
        self._wrap = []

        sev = SEVERITY.get(finding.severity, SEVERITY["info"])
        tk.Frame(self, bg=sev["color"], width=4).pack(side="left", fill="y")

        self.body = tk.Frame(self, bg=C.CARD)
        self.body.pack(side="left", fill="both", expand=True, padx=16, pady=(11, 11))

        head = tk.Frame(self.body, bg=C.CARD)
        head.pack(fill="x")
        tk.Label(head, text=sev["label"], bg=sev["dim"], fg=sev["color"],
                 font=(FAMILY, 7, "bold"), padx=8, pady=3).pack(side="left")
        tk.Label(head, text=CATEGORY_LABELS.get(finding.category, finding.category),
                 bg=C.CARD, fg=C.DIM, font=(FAMILY, 8)).pack(side="left", padx=10)
        meta = []
        if finding.count:
            meta.append("%d kejadian" % finding.count)
        if finding.last:
            meta.append("terakhir " + finding.last)
        if meta:
            tk.Label(head, text="  ·  ".join(meta), bg=C.CARD, fg=C.DIM,
                     font=(FAMILY, 8)).pack(side="right")

        title = tk.Label(self.body, text=finding.title, bg=C.CARD, fg=C.TEXT,
                         font=(FAMILY, 11, "bold"), anchor="w", justify="left")
        title.pack(fill="x", pady=(7, 2))
        self._wrap.append(title)
        if finding.summary:
            summary = tk.Label(self.body, text=finding.summary, bg=C.CARD, fg=C.MUTED,
                               font=(FAMILY, 9), anchor="w", justify="left")
            summary.pack(fill="x")
            self._wrap.append(summary)

        row = tk.Frame(self.body, bg=C.CARD)
        row.pack(fill="x", pady=(7, 0))
        self.toggle = tk.Label(row, text="Penyebab & solusi   ▾", bg=C.CARD, fg=C.ACCENT,
                               font=(FAMILY, 8, "bold"), cursor="hand2")
        self.toggle.pack(side="left")
        self.toggle.bind("<Button-1>", lambda _e: self.toggle_details())
        if on_copy:
            copy = tk.Label(row, text="Salin", bg=C.CARD, fg=C.DIM,
                            font=(FAMILY, 8), cursor="hand2")
            copy.pack(side="right")
            copy.bind("<Button-1>", lambda _e: self.on_copy(finding))
        self.bind("<Configure>", self._resize)

    def _resize(self, event):
        wrap = max(320, event.width - 60)
        for label in self._wrap:
            try:
                label.configure(wraplength=wrap)
            except tk.TclError:
                pass

    def toggle_details(self):
        if self.details is None:
            self._build_details()
        if self.expanded:
            self.details.forget()
            self.toggle.configure(text="Penyebab & solusi   ▾")
        else:
            self.details.pack(fill="x")
            self.toggle.configure(text="Sembunyikan   ▴")
        self.expanded = not self.expanded

    def _section(self, parent, text):
        tk.Label(parent, text=text, bg=C.CARD, fg=C.DIM, font=(FAMILY, 7, "bold")).pack(
            anchor="w", pady=(12, 4))

    def _build_details(self):
        finding = self.finding
        box = tk.Frame(self.body, bg=C.CARD)

        if finding.evidence:
            self._section(box, "BUKTI")
            for line in finding.evidence:
                label = tk.Label(box, text="•  " + str(line), bg=C.CARD, fg=C.MUTED,
                                 font=mono(8), anchor="w", justify="left")
                label.pack(fill="x", pady=1)
                self._wrap.append(label)

        if finding.cause:
            self._section(box, "PENYEBAB YANG MUNGKIN")
            label = tk.Label(box, text=finding.cause, bg=C.CARD, fg="#c9d6e6",
                             font=(FAMILY, 9), anchor="w", justify="left")
            label.pack(fill="x")
            self._wrap.append(label)

        if finding.steps:
            self._section(box, "LANGKAH SOLUSI")
            for index, step in enumerate(finding.steps, 1):
                row = tk.Frame(box, bg=C.CARD)
                row.pack(fill="x", pady=2)
                tk.Label(row, text="%d." % index, bg=C.CARD, fg=C.ACCENT,
                         font=(FAMILY, 9, "bold"), width=3, anchor="nw").pack(
                    side="left", anchor="n")
                label = tk.Label(row, text=step, bg=C.CARD, fg="#c9d6e6",
                                 font=(FAMILY, 9), anchor="w", justify="left")
                label.pack(side="left", fill="x", expand=True)
                self._wrap.append(label)

        usable = [a for a in finding.actions if a in actions.ACTIONS]
        if usable:
            self._section(box, "TINDAKAN OTOMATIS")
            holder = tk.Frame(box, bg=C.CARD)
            holder.pack(fill="x")
            row = None
            for index, action_id in enumerate(usable):
                if index % 3 == 0:
                    row = tk.Frame(holder, bg=C.CARD)
                    row.pack(fill="x", pady=2)
                act = actions.ACTIONS[action_id]
                button(row, act.label, lambda a=action_id: self.on_action(a),
                       variant="ghost", size=8, padx=10, pady=5).pack(side="left", padx=(0, 6))

        self.details = box
        wrap = max(320, self.winfo_width() - 60)
        for label in self._wrap:
            try:
                label.configure(wraplength=wrap)
            except tk.TclError:
                pass


# ------------------------------------------------------------------------- app
class App(tk.Tk):
    def __init__(self, demo_data: dict | None = None, selftest: bool = False):
        super().__init__()
        self.title("%s — %s v%s" % (APP_NAME, APP_TAGLINE, __version__))
        self.configure(bg=C.BG)
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        width = min(1340, max(1000, screen_w - 40))
        height = min(880, max(620, screen_h - 90))
        self.geometry("%dx%d+%d+%d" % (width, height,
                                       max(0, (screen_w - width) // 2),
                                       max(0, (screen_h - height) // 2 - 10)))
        self.minsize(1000, 620)
        setup_ttk(self)
        dark_titlebar(self)

        self.demo_data = demo_data
        self.selftest = selftest
        self.data = {}
        self.analysis = None
        self.queue: queue.Queue = queue.Queue()
        self.scanning = False
        self.pending_actions = 0
        self.sev_filter = "all"
        self.cat_filter = None
        self.search_var = tk.StringVar()
        self.deep_var = tk.BooleanVar(value=False)
        self.check_vars: dict[str, tk.BooleanVar] = {}
        self.chip_buttons: dict[str, tk.Button] = {}
        self._auto_expanded = True
        self.cat_buttons: dict = {}
        self.log_win = None
        self.log_text = None
        self.log_buffer: list[str] = []

        self.admin = actions.is_admin()
        self._build()
        self.bind("<F5>", lambda _e: self.start_scan())
        self.bind("<Control-e>", lambda _e: self.export_report())

        if demo_data:
            self.after(120, self._load_demo)
        if selftest:
            self.after(1600, self._selftest_done)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ build
    def _build(self):
        self._build_statusbar()
        self._build_topbar()
        body = tk.Frame(self, bg=C.BG)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        self._build_content(body)

    def _build_topbar(self):
        top = tk.Frame(self, bg=C.PANEL, height=70)
        top.pack(fill="x", side="top")
        top.pack_propagate(False)

        mark = tk.Canvas(top, width=38, height=38, bg=C.PANEL, highlightthickness=0)
        mark.pack(side="left", padx=(20, 12), pady=16)
        mark.create_oval(1, 1, 37, 37, fill=C.ACCENT, outline="")
        mark.create_rectangle(11, 17, 27, 21, fill="#ffffff", outline="")
        mark.create_rectangle(17, 11, 21, 27, fill="#ffffff", outline="")

        brand = tk.Frame(top, bg=C.PANEL)
        brand.pack(side="left", pady=16)
        tk.Label(brand, text=APP_NAME, bg=C.PANEL, fg=C.TEXT,
                 font=(FAMILY, 14, "bold")).pack(anchor="w")
        tk.Label(brand, text="Deteksi error, bug & penyebab hang Windows",
                 bg=C.PANEL, fg=C.DIM, font=font(8)).pack(anchor="w")

        right = tk.Frame(top, bg=C.PANEL)
        right.pack(side="right", padx=20)
        self.scan_button = button(right, "Pindai Sekarang", self.start_scan,
                                  variant="primary", size=10, bold=True, padx=18, pady=8)
        self.scan_button.pack(side="right", padx=(10, 0))
        button(right, "Ekspor Laporan", self.export_report, variant="ghost",
               size=9, padx=14, pady=8).pack(side="right", padx=(10, 0))
        button(right, "Log", self._open_log, variant="quiet", size=9,
               padx=12, pady=8).pack(side="right")

        if self.admin:
            tk.Label(right, text="ADMIN", bg=C.OK_DIM, fg=C.OK, font=(FAMILY, 7, "bold"),
                     padx=9, pady=4).pack(side="right", padx=(12, 0))
        else:
            button(right, "Jalankan sebagai Admin", self._elevate, variant="ghost",
                   size=8, padx=12, pady=7).pack(side="right", padx=(12, 0))

    def _build_statusbar(self):
        bar = tk.Frame(self, bg=C.PANEL)
        bar.pack(fill="x", side="bottom")
        inner = tk.Frame(bar, bg=C.PANEL)
        inner.pack(fill="x", padx=20, pady=(7, 5))
        self.status_left = tk.Label(inner, text="Siap memindai.", bg=C.PANEL, fg=C.MUTED,
                                    font=font(8), anchor="w")
        self.status_left.pack(side="left")
        self.status_right = tk.Label(inner, text="v%s" % __version__, bg=C.PANEL, fg=C.DIM,
                                     font=font(8), anchor="e")
        self.status_right.pack(side="right")
        self.progress = ProgressBar(bar)
        self.progress.pack(fill="x", side="bottom")

    def _build_sidebar(self, parent):
        wrap = tk.Frame(parent, bg=C.PANEL, width=318)
        wrap.pack(side="left", fill="y")
        wrap.pack_propagate(False)
        area = ScrollArea(wrap, bg=C.PANEL)
        area.pack(fill="both", expand=True)
        self.sidebar_area = area
        root = area.inner

        # Kartu skor
        health = tk.Frame(root, bg=C.CARD, highlightthickness=1, highlightbackground=C.BORDER)
        health.pack(fill="x", padx=14, pady=(16, 10))
        self.gauge = Gauge(health, bg=C.CARD)
        self.gauge.pack(pady=(12, 2))
        self.grade_label = tk.Label(health, text="Belum ada data", bg=C.CARD, fg=C.MUTED,
                                    font=font(9))
        self.grade_label.pack()
        counts = tk.Frame(health, bg=C.CARD)
        counts.pack(fill="x", padx=10, pady=(10, 12))
        self.count_labels = {}
        for key, text in (("critical", "Kritis"), ("warning", "Perhatian"),
                          ("info", "Info"), ("ok", "Baik")):
            cell = tk.Frame(counts, bg=C.CARD)
            cell.pack(side="left", expand=True)
            value = tk.Label(cell, text="0", bg=C.CARD, fg=SEVERITY[key]["color"],
                             font=(FAMILY, 13, "bold"))
            value.pack()
            tk.Label(cell, text=text, bg=C.CARD, fg=C.DIM, font=font(7)).pack()
            self.count_labels[key] = value

        # Ringkasan sistem
        self.summary_box = self._side_card(root, "RINGKASAN SISTEM")
        self.summary_rows = tk.Frame(self.summary_box, bg=C.CARD)
        self.summary_rows.pack(fill="x", padx=12, pady=(0, 12))
        self._render_summary([])

        # Filter kategori
        self.filter_box = self._side_card(root, "KATEGORI")
        self.filter_rows = tk.Frame(self.filter_box, bg=C.CARD)
        self.filter_rows.pack(fill="x", padx=10, pady=(0, 12))
        self._render_categories()

        # Opsi pemindaian
        options = self._side_card(root, "PEMINDAIAN")
        holder = tk.Frame(options, bg=C.CARD)
        holder.pack(fill="x", padx=12, pady=(0, 12))
        for chk in checks.CHECKS:
            var = tk.BooleanVar(value=True)
            self.check_vars[chk["key"]] = var
            tk.Checkbutton(
                holder, text=chk["label"], variable=var, bg=C.CARD, fg=C.TEXT,
                activebackground=C.CARD, activeforeground=C.TEXT, selectcolor=C.INPUT,
                font=font(8), anchor="w", bd=0, highlightthickness=0, cursor="hand2",
            ).pack(fill="x", anchor="w")
            tk.Label(holder, text=chk["hint"], bg=C.CARD, fg=C.DIM, font=font(7),
                     anchor="w", justify="left", wraplength=240).pack(
                fill="x", padx=(22, 0), pady=(0, 5))
        tk.Frame(holder, bg=C.BORDER_SOFT, height=1).pack(fill="x", pady=6)
        tk.Checkbutton(
            holder, text="Pemindaian mendalam (SFC)", variable=self.deep_var,
            bg=C.CARD, fg=C.TEXT, activebackground=C.CARD, activeforeground=C.TEXT,
            selectcolor=C.INPUT, font=font(8), anchor="w", bd=0,
            highlightthickness=0, cursor="hand2",
        ).pack(fill="x", anchor="w")
        tk.Label(holder, text="Verifikasi file sistem, 5-15 menit, butuh admin.",
                 bg=C.CARD, fg=C.DIM, font=font(7), anchor="w", justify="left",
                 wraplength=240).pack(fill="x", padx=(22, 0))

        tk.Label(root, text="PC Doctor v%s · data lokal, tanpa upload" % __version__,
                 bg=C.PANEL, fg=C.DIM, font=font(7)).pack(pady=(4, 16))

    def _side_card(self, parent, title):
        card = tk.Frame(parent, bg=C.CARD, highlightthickness=1, highlightbackground=C.BORDER)
        card.pack(fill="x", padx=14, pady=(0, 10))
        tk.Label(card, text=title, bg=C.CARD, fg=C.DIM, font=(FAMILY, 7, "bold")).pack(
            anchor="w", padx=12, pady=(11, 7))
        return card

    def _build_content(self, parent):
        content = tk.Frame(parent, bg=C.BG)
        content.pack(side="left", fill="both", expand=True)

        head = tk.Frame(content, bg=C.BG)
        head.pack(fill="x", padx=22, pady=(18, 8))
        left = tk.Frame(head, bg=C.BG)
        left.pack(side="left", anchor="w")
        tk.Label(left, text="Hasil Pemindaian", bg=C.BG, fg=C.TEXT,
                 font=(FAMILY, 16, "bold")).pack(anchor="w")
        self.subtitle = tk.Label(left, text="Belum ada pemindaian — klik Pindai Sekarang.",
                                 bg=C.BG, fg=C.DIM, font=font(9))
        self.subtitle.pack(anchor="w", pady=(2, 0))

        entry_box = tk.Frame(head, bg=C.INPUT, highlightthickness=1,
                             highlightbackground=C.BORDER)
        entry_box.pack(side="right", anchor="e", pady=(6, 0))
        tk.Label(entry_box, text="⌕", bg=C.INPUT, fg=C.DIM, font=(FAMILY, 11)).pack(
            side="left", padx=(9, 2))
        entry = tk.Entry(entry_box, textvariable=self.search_var, bg=C.INPUT, fg=C.TEXT,
                         insertbackground=C.TEXT, relief="flat", bd=0, width=24,
                         font=font(9))
        entry.pack(side="left", padx=(0, 8), pady=7)
        self.search_var.trace_add("write", lambda *_a: self._render())

        chips = tk.Frame(content, bg=C.BG)
        chips.pack(fill="x", padx=22, pady=(4, 10))
        self.chip_row = tk.Frame(chips, bg=C.BG)
        self.chip_row.pack(side="left")
        self._render_chips()

        self.list_area = ScrollArea(content, bg=C.BG)
        self.list_area.pack(fill="both", expand=True, padx=(6, 0))
        self._render_empty()

    # --------------------------------------------------------------- rendering
    def _render_chips(self):
        for child in self.chip_row.winfo_children():
            child.destroy()
        self.chip_buttons = {}
        counts = self.analysis.counts if self.analysis else {}
        options = [
            ("all", "Semua", sum(counts.values()) if counts else 0),
            ("critical", "Kritis", counts.get("critical", 0)),
            ("warning", "Perhatian", counts.get("warning", 0)),
            ("info", "Info", counts.get("info", 0)),
            ("ok", "Baik", counts.get("ok", 0)),
        ]
        for key, label, count in options:
            text = "%s  %d" % (label, count) if counts else label
            active = self.sev_filter == key
            if key == "all":
                color = C.ACCENT
            else:
                color = SEVERITY[key]["color"]
            b = tk.Button(
                self.chip_row, text=text, command=lambda k=key: self._set_filter(k),
                bg=(SEVERITY[key]["dim"] if key != "all" else C.ACCENT_DIM) if active else C.CARD,
                fg=color if active else C.MUTED,
                activebackground=C.CARD_ALT, activeforeground=color,
                relief="flat", bd=0, highlightthickness=0, takefocus=0, cursor="hand2",
                font=(FAMILY, 8, "bold" if active else "normal"), padx=12, pady=5,
            )
            b.pack(side="left", padx=(0, 6))
            self.chip_buttons[key] = b

    def _set_filter(self, key):
        self.sev_filter = key
        self._render_chips()
        self._render()

    def _render_categories(self):
        for child in self.filter_rows.winfo_children():
            child.destroy()
        self.cat_buttons = {}
        categories = [("__all__", "Semua kategori")]
        if self.analysis:
            present = {f.category for f in self.analysis.findings}
            categories += [(c, CATEGORY_LABELS[c]) for c in CATEGORY_ORDER if c in present]
        for key, label in categories:
            active = (self.cat_filter is None and key == "__all__") or self.cat_filter == key
            count = 0
            if self.analysis and key != "__all__":
                count = len([f for f in self.analysis.findings if f.category == key])
            text = "%s%s" % (label, ("   %d" % count) if count else "")
            b = tk.Button(
                self.filter_rows, text=text, command=lambda k=key: self._set_category(k),
                bg=C.CARD_ALT if active else C.CARD, fg=C.TEXT if active else C.MUTED,
                activebackground=C.CARD_ALT, activeforeground=C.TEXT, relief="flat", bd=0,
                highlightthickness=0, takefocus=0, cursor="hand2", anchor="w",
                font=font(8, "bold" if active else "normal"), padx=8, pady=5,
            )
            b.pack(fill="x", pady=1)
            self.cat_buttons[key] = b

    def _set_category(self, key):
        self.cat_filter = None if key == "__all__" else key
        self._render_categories()
        self._render()

    def _render_summary(self, rows):
        for child in self.summary_rows.winfo_children():
            child.destroy()
        if not rows:
            tk.Label(self.summary_rows, text="Belum ada data. Jalankan pemindaian.",
                     bg=C.CARD, fg=C.DIM, font=font(8), anchor="w",
                     justify="left", wraplength=250).pack(fill="x")
            return
        for row in rows:
            line = tk.Frame(self.summary_rows, bg=C.CARD)
            line.pack(fill="x", pady=2)
            tk.Label(line, text=row["label"], bg=C.CARD, fg=C.DIM, font=font(8),
                     anchor="w").pack(side="left")
            tk.Label(line, text=row["value"], bg=C.CARD, fg=C.TEXT, font=font(8),
                     anchor="e", justify="right", wraplength=170).pack(side="right")

    def _render_empty(self):
        self.list_area.clear()
        holder = tk.Frame(self.list_area.inner, bg=C.BG)
        holder.pack(pady=70)
        tk.Label(holder, text="＋", bg=C.BG, fg=C.ACCENT,
                 font=(FAMILY, 34)).pack()
        tk.Label(holder, text="Siap memindai komputer ini", bg=C.BG, fg=C.TEXT,
                 font=(FAMILY, 14, "bold")).pack(pady=(6, 4))
        tk.Label(holder, text="PC Doctor membaca Event Log, status disk/SMART, driver, layanan,\n"
                              "startup, suhu, dan mengubahnya menjadi daftar masalah + solusi.",
                 bg=C.BG, fg=C.MUTED, font=font(9), justify="center").pack()
        button(holder, "Mulai Pemindaian", self.start_scan, variant="primary",
               size=10, bold=True, padx=20, pady=9).pack(pady=18)

    def _visible(self, finding) -> bool:
        if self.sev_filter != "all" and finding.severity != self.sev_filter:
            return False
        if self.cat_filter and finding.category != self.cat_filter:
            return False
        query = self.search_var.get().strip().lower()
        if query:
            haystack = " ".join([
                finding.title, finding.summary, finding.cause,
                " ".join(finding.steps), " ".join(finding.evidence),
                CATEGORY_LABELS.get(finding.category, ""),
            ]).lower()
            if query not in haystack:
                return False
        return True

    def _render(self):
        if not hasattr(self, "list_area"):
            return
        self.list_area.clear()
        if not self.analysis:
            self._render_empty()
            return
        visible = [f for f in self.analysis.findings if self._visible(f)]
        if not visible:
            holder = tk.Frame(self.list_area.inner, bg=C.BG)
            holder.pack(pady=60)
            tk.Label(holder, text="Tidak ada temuan pada filter ini", bg=C.BG, fg=C.TEXT,
                     font=(FAMILY, 12, "bold")).pack()
            tk.Label(holder, text="Coba pilih \"Semua\" atau hapus kata kunci pencarian.",
                     bg=C.BG, fg=C.MUTED, font=font(9)).pack(pady=4)
            return
        for finding in visible:
            card = FindingCard(self.list_area.inner, finding, self._on_action,
                               on_copy=self._copy_finding)
            card.pack(fill="x", padx=(18, 22), pady=(0, 10))

    # ---------------------------------------------------------------- scanning
    def start_scan(self):
        if self.scanning:
            return
        self.scanning = True
        self._auto_expanded = False
        self.scan_button.configure(state="disabled", text="Memindai...")
        self.progress.set(0)
        self.sev_filter = "all"
        self.cat_filter = None
        self.search_var.set("")
        self._render_chips()
        self._render_categories()
        self.list_area.clear()
        busy = tk.Frame(self.list_area.inner, bg=C.BG)
        busy.pack(pady=60)
        tk.Label(busy, text="Memindai...", bg=C.BG, fg=C.TEXT,
                 font=(FAMILY, 13, "bold")).pack()
        tk.Label(busy, text="Membaca log, disk, driver, dan konfigurasi. Mohon tunggu.",
                 bg=C.BG, fg=C.MUTED, font=font(9)).pack(pady=6)
        self.status_left.configure(text="Memulai pemindaian...")
        self._log("=== Pemindaian dimulai ===")
        selected = [c for c in checks.CHECKS if self.check_vars[c["key"]].get()]
        if not selected:
            selected = list(checks.CHECKS)
        self._scan_started = time.time()
        threading.Thread(target=self._worker, args=(selected, self.deep_var.get()),
                         daemon=True).start()
        self.after(80, self._poll)

    def _worker(self, selected, deep):
        data = {}
        total = sum(c["weight"] for c in selected) + (2.0 if deep else 0)
        done = 0.0
        for chk in selected:
            self.queue.put(("status", "Memeriksa: " + chk["label"]))
            self.queue.put(("log", "→ " + chk["label"]))
            start = time.time()
            try:
                result = chk["fn"]()
            except Exception as exc:  # noqa: BLE001 - laporkan, jangan hentikan scan
                result = {"__error__": str(exc)}
            data[chk["key"]] = result
            done += chk["weight"]
            self.queue.put(("progress", done / total * 100))
            note = result.get("__error__") if isinstance(result, dict) else None
            self.queue.put(("log", "   %s (%.1fs)%s" % (
                chk["key"], time.time() - start, (" — " + str(note)[:160]) if note else "")))

        if deep:
            self.queue.put(("status", "Memverifikasi file sistem (SFC)..."))
            data["deep"] = self._deep_scan()
            done += 2.0
            self.queue.put(("progress", 99.0))

        analysis = analyze_mod.analyze(data, admin=actions.is_admin())
        self.queue.put(("done", (data, analysis)))

    def _deep_scan(self) -> dict:
        if not actions.is_admin():
            return {"__error__": "Butuh hak administrator untuk menjalankan SFC."}
        lines = []
        try:
            for line in ps.run_ps_stream("sfc.exe /verifyonly"):
                if not line.strip():
                    continue
                lines.append(line)
                if "%" in line:
                    self.queue.put(("status", "SFC: " + line.strip()[:70]))
                self.queue.put(("log", "sfc  " + line.strip()[:180]))
        except Exception as exc:  # noqa: BLE001
            return {"__error__": "SFC gagal dijalankan: %s" % exc}
        text = " ".join(lines).lower()
        if "did not find any integrity violations" in text:
            verdict = "clean"
        elif "found corrupt files" in text or "successfully repaired" in text:
            verdict = "corrupt"
        else:
            verdict = "unknown"
        return {"verdict": verdict, "output": lines[-60:]}

    def _poll(self):
        keep = self.scanning or self.pending_actions > 0
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "status":
                    self.status_left.configure(text=payload)
                elif kind == "progress":
                    self.progress.set(payload)
                elif kind == "log":
                    self._log(payload)
                elif kind == "action_log":
                    self._log(payload)
                elif kind == "action_done":
                    self.pending_actions = max(0, self.pending_actions - 1)
                    self.status_left.configure(
                        text="Aksi selesai. Jalankan pemindaian ulang untuk memverifikasi.")
                    keep = keep or self.pending_actions > 0
                elif kind == "done":
                    data, analysis = payload
                    elapsed = time.time() - getattr(self, "_scan_started", time.time())
                    self._apply_results(data, analysis)
                    self.status_left.configure(
                        text="Selesai dalam %.1f detik — %d temuan." % (
                            elapsed, len([f for f in analysis.findings if f.severity != "ok"])))
                    self.scanning = False
                    self.scan_button.configure(state="normal", text="Pindai Ulang")
                    self.progress.set(100)
        except queue.Empty:
            pass
        if keep or self.scanning:
            self.after(80, self._poll)

    def _apply_results(self, data, analysis):
        self.data = data
        self.analysis = analysis
        self.gauge.draw(analysis.score)
        self.grade_label.configure(
            text="%s · %s" % (analysis.grade,
                              time.strftime("%H:%M") if not self.demo_data else "data demo"),
            fg=C.OK if analysis.score >= 85 else C.WARNING if analysis.score >= 50 else C.CRITICAL)
        for key, label in self.count_labels.items():
            label.configure(text=str(analysis.counts.get(key, 0)))
        self._render_summary(analysis.system_summary)
        self._render_categories()
        self._render_chips()
        self._render()
        admin_text = "admin" if analysis.admin else "tanpa admin"
        self.subtitle.configure(
            text="%s · %d temuan · %s" % (
                analysis.generated_at,
                len([f for f in analysis.findings if f.severity != "ok"]),
                admin_text))
        self.status_right.configure(text="Skor %d/100" % analysis.score)
        self._save_last()

    def _save_last(self):
        try:
            folder = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                                  "PCDoctor")
            os.makedirs(folder, exist_ok=True)
            path = os.path.join(folder, "scan-terakhir.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(report.build_json(self.analysis, self.data))
        except Exception:
            pass

    def _load_demo(self):
        analysis = analyze_mod.analyze(self.demo_data, admin=self.admin)
        self._apply_results(self.demo_data, analysis)
        self.status_left.configure(text="Mode demo: data contoh dari pemindaian tersimpan.")
        self.scan_button.configure(text="Pindai Ulang")

    def _selftest_done(self):
        print("SELFTEST_OK score=%s findings=%d" % (
            self.analysis.score if self.analysis else -1,
            len(self.analysis.findings) if self.analysis else -1))
        self.destroy()

    # ------------------------------------------------------------------ actions
    def _on_action(self, action_id):
        act = actions.ACTIONS.get(action_id)
        if not act:
            return
        if act.confirm and not messagebox.askyesno(
                "Konfirmasi", act.confirm + "\n\n" + act.desc, parent=self):
            return
        self._open_log()
        self._log("")
        self._log("▶ " + act.label)
        self.pending_actions += 1
        self.status_left.configure(text="Menjalankan: " + act.label)

        def run():
            try:
                actions.execute(action_id, lambda line: self.queue.put(("action_log", line)))
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("action_log", "Gagal: %s" % exc))
            self.queue.put(("action_done", None))

        threading.Thread(target=run, daemon=True).start()
        self.after(80, self._poll)

    def _elevate(self):
        if actions.relaunch_as_admin():
            self.destroy()
        else:
            messagebox.showwarning("Gagal", "Permintaan hak administrator dibatalkan.", parent=self)

    def _copy_finding(self, finding):
        lines = [finding.title, finding.summary, "", "Penyebab:", finding.cause, "", "Solusi:"]
        lines += ["%d. %s" % (i, s) for i, s in enumerate(finding.steps, 1)]
        lines += ["", "Bukti:"] + ["- " + e for e in finding.evidence]
        self.clipboard_clear()
        self.clipboard_append("\n".join(lines))
        self.status_left.configure(text="Temuan disalin ke clipboard.")

    def export_report(self):
        if not self.analysis:
            messagebox.showinfo("Belum ada hasil", "Jalankan pemindaian terlebih dahulu.", parent=self)
            return
        path = filedialog.asksaveasfilename(
            parent=self, title="Simpan laporan", defaultextension=".html",
            initialfile=report.default_report_name() + ".html",
            filetypes=[("Laporan HTML", "*.html")])
        if not path:
            return
        try:
            html_path, _json_path = report.save_report(self.analysis, self.data, path)
        except OSError as exc:
            messagebox.showerror("Gagal menyimpan", str(exc), parent=self)
            return
        self._log("Laporan disimpan: " + html_path)
        self.status_left.configure(text="Laporan disimpan.")
        if messagebox.askyesno("Laporan tersimpan",
                               "Laporan disimpan:\n%s\n\nBuka sekarang?" % html_path, parent=self):
            try:
                os.startfile(html_path)  # type: ignore[attr-defined]
            except OSError:
                pass

    # --------------------------------------------------------------------- log
    def _open_log(self):
        if self.log_win is not None and self.log_win.winfo_exists():
            self.log_win.lift()
            return
        win = tk.Toplevel(self)
        win.title("PC Doctor — Log Aktivitas")
        win.geometry("780x430")
        win.configure(bg=C.BG)
        dark_titlebar(win)
        text = tk.Text(win, bg=C.INPUT, fg="#c9d6e6", insertbackground=C.TEXT,
                       relief="flat", bd=0, font=mono(9), wrap="word", padx=12, pady=10)
        bar = ttk.Scrollbar(win, orient="vertical", command=text.yview,
                            style="Dark.Vertical.TScrollbar")
        text.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        text.pack(fill="both", expand=True)
        text.configure(state="disabled")
        self.log_win = win
        self.log_text = text
        for line in self.log_buffer[-400:]:
            self._append_text(line)

    def _append_text(self, line):
        if self.log_text is None:
            return
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _log(self, line):
        stamp = time.strftime("%H:%M:%S")
        entry = "%s  %s" % (stamp, line) if line else ""
        self.log_buffer.append(entry)
        if len(self.log_buffer) > 1200:
            self.log_buffer = self.log_buffer[-800:]
        if self.log_win is not None and self.log_win.winfo_exists():
            self._append_text(entry)

    def _on_close(self):
        self.destroy()
