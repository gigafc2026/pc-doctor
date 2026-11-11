#!/usr/bin/env python3
"""PC Doctor — pemindai error, bug, dan penyebab hang Windows.

Pemakaian:
    python app.py                # antarmuka
    python app.py --cli          # hasil di terminal
    python app.py --cli --json hasil.json
    python app.py --demo FILE    # tampilkan data pemindaian tersimpan
"""

from __future__ import annotations

import ctypes
import json
import sys


def _enable_dpi() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def main() -> int:
    argv = sys.argv[1:]
    if "--cli" in argv:
        from pcdoctor.cli import main as cli_main
        return cli_main(argv)

    demo = None
    if "--demo" in argv:
        index = argv.index("--demo")
        path = argv[index + 1] if len(argv) > index + 1 else "collect_test.json"
        try:
            with open(path, encoding="utf-8") as fh:
                demo = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            print("Gagal memuat data demo: %s" % exc, file=sys.stderr)
            return 2

    _enable_dpi()
    from pcdoctor.ui import App

    app = App(demo_data=demo, selftest="--selftest" in argv)
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
