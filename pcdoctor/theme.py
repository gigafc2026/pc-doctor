"""Tema warna, font, dan gaya ttk untuk antarmuka gelap."""

from __future__ import annotations

import ctypes
from tkinter import ttk

FAMILY = "Segoe UI"
MONO = "Consolas"


class C:
    BG = "#0a0f16"
    PANEL = "#0f1722"
    CARD = "#151f2d"
    CARD_ALT = "#192535"
    BORDER = "#22303f"
    BORDER_SOFT = "#1b2735"
    TEXT = "#e8eff9"
    MUTED = "#93a4bd"
    DIM = "#5f7288"
    ACCENT = "#4c8dff"
    ACCENT_HOVER = "#6ba1ff"
    ACCENT_DIM = "#1b3a63"
    CRITICAL = "#f4586b"
    CRITICAL_DIM = "#3a1a22"
    WARNING = "#f2a33c"
    WARNING_DIM = "#3a2a14"
    INFO = "#4fb3f0"
    INFO_DIM = "#12303f"
    OK = "#33c98b"
    OK_DIM = "#123326"
    INPUT = "#0c131d"
    STRIPE = "#2b3a4d"


SEVERITY = {
    "critical": {"label": "KRITIS", "color": C.CRITICAL, "dim": C.CRITICAL_DIM, "rank": 0},
    "warning": {"label": "PERHATIAN", "color": C.WARNING, "dim": C.WARNING_DIM, "rank": 1},
    "info": {"label": "INFO", "color": C.INFO, "dim": C.INFO_DIM, "rank": 2},
    "ok": {"label": "BAIK", "color": C.OK, "dim": C.OK_DIM, "rank": 3},
}

CATEGORY_LABELS = {
    "stability": "Stabilitas & Crash",
    "hang": "Hang & Tidak Merespon",
    "disk": "Penyimpanan",
    "memory": "Memori",
    "driver": "Driver & Perangkat",
    "service": "Layanan & Startup",
    "perf": "Performa",
    "config": "Konfigurasi",
    "hw": "Hardware & Suhu",
    "security": "Keamanan",
}

CATEGORY_ORDER = [
    "stability",
    "hang",
    "disk",
    "memory",
    "hw",
    "driver",
    "service",
    "perf",
    "config",
    "security",
]


def font(size: int = 10, weight: str = "normal") -> tuple:
    return (FAMILY, size, weight)


def mono(size: int = 9) -> tuple:
    return (MONO, size)


def setup_ttk(root) -> None:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(
        "Dark.Vertical.TScrollbar",
        background=C.BORDER,
        troughcolor=C.BG,
        bordercolor=C.BG,
        arrowcolor=C.MUTED,
        darkcolor=C.BORDER,
        lightcolor=C.BORDER,
        relief="flat",
        width=11,
    )
    style.map(
        "Dark.Vertical.TScrollbar",
        background=[("active", C.DIM)],
        arrowcolor=[("active", C.TEXT)],
    )
    style.configure(
        "Thin.Horizontal.TProgressbar",
        troughcolor=C.BORDER_SOFT,
        background=C.ACCENT,
        bordercolor=C.BORDER_SOFT,
        lightcolor=C.ACCENT,
        darkcolor=C.ACCENT,
        thickness=4,
    )


def dark_titlebar(window) -> None:
    """Judul jendela versi gelap (Windows 10 1809+ / Windows 11)."""
    try:
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        if not hwnd:
            hwnd = ctypes.windll.user32.FindWindowW(None, window.title())
        if not hwnd:
            return
        value = ctypes.c_int(1)
        for attribute in (20, 19):
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attribute, ctypes.byref(value), ctypes.sizeof(value)
            )
        swp = 0x0001 | 0x0002 | 0x0004 | 0x0020
        ctypes.windll.user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0, swp)
    except Exception:
        pass
