"""Aksi perbaikan yang bisa dijalankan langsung dari aplikasi.

Dua model eksekusi:
* cepat   -> dijalankan di latar belakang, output ditampilkan di jendela log
* jendela -> PowerShell baru yang terlihat (untuk SFC/DISM/chkdsk yang lama),
             otomatis meminta hak administrator lewat UAC bila perlu.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass

from . import ps

_CREATE_NO_WINDOW = 0x08000000


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


@dataclass(frozen=True)
class Action:
    id: str
    label: str
    desc: str
    kind: str = "ps"          # ps | open | run
    body: str = ""            # skrip / target
    needs_admin: bool = False
    window: bool = False      # jalankan di jendela PowerShell terlihat
    confirm: str = ""         # teks konfirmasi (kosong = tanpa konfirmasi)
    args: tuple = ()


ACTIONS: dict[str, Action] = {}


def _add(a: Action) -> None:
    ACTIONS[a.id] = a


# ---------------------------------------------------------------- perbaikan
_add(Action(
    "fast_startup_off",
    "Matikan Fast Startup",
    "Memperbaiki hang saat shutdown/boot dan crash setelah hibernasi.",
    body=r"""
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
$cur = (Get-ItemProperty $key -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled
if ($cur -eq 0) { Write-Host 'Fast Startup sudah nonaktif.' } else {
    Set-ItemProperty $key -Name HiberbootEnabled -Value 0 -Type DWord
    Write-Host 'Fast Startup dinonaktifkan. Perubahan aktif setelah restart.'
}
""",
    needs_admin=True,
    confirm="Fast Startup akan dimatikan. Komputer perlu restart agar berlaku.\n\nLanjutkan?",
))

_add(Action(
    "pagefile_auto",
    "Atur pagefile otomatis",
    "Membiarkan Windows mengelola ukuran pagefile agar tidak kehabisan memori.",
    body=r"""
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.AutomaticManagedPagefile) {
    Write-Host 'Pagefile sudah dikelola otomatis oleh Windows.'
} else {
    $cs | Set-CimInstance -Property @{ AutomaticManagedPagefile = $true }
    Write-Host 'Pagefile sekarang dikelola otomatis. Restart diperlukan.'
}
""",
    needs_admin=True,
    confirm="Pagefile akan diatur ke mode otomatis (butuh restart).\n\nLanjutkan?",
))

_add(Action(
    "sfc_verify",
    "Verifikasi file sistem (SFC)",
    "Memeriksa file Windows yang rusak tanpa mengubah apa pun.",
    body=r"Write-Host 'Memeriksa integritas file sistem...'; sfc.exe /verifyonly",
    needs_admin=True,
    window=True,
))

_add(Action(
    "sfc_scan",
    "Perbaiki file sistem (SFC)",
    "Memperbaiki file Windows yang rusak/hilang. Bisa 10-20 menit.",
    body=r"Write-Host 'Memperbaiki file sistem (sfc /scannow)...'; sfc.exe /scannow",
    needs_admin=True,
    window=True,
))

_add(Action(
    "dism_restore",
    "Perbaiki image Windows (DISM)",
    "Memulihkan komponen Windows dari sumber resmi Microsoft.",
    body=r"Write-Host 'Memperbaiki image Windows (DISM)...'; DISM.exe /Online /Cleanup-Image /RestoreHealth",
    needs_admin=True,
    window=True,
))

_add(Action(
    "chkdsk_scan",
    "Pindai disk C: (chkdsk)",
    "Memeriksa kerusakan filesystem tanpa restart (mode online).",
    body=r"Write-Host 'Memindai filesystem C: ...'; chkdsk.exe C: /scan",
    needs_admin=True,
    window=True,
))

_add(Action(
    "clean_temp",
    "Bersihkan file sementara",
    "Menghapus isi folder TEMP pengguna (aman, tidak menyentuh dokumen).",
    body=r"""
$freed = 0
$count = 0
foreach ($f in @(Get-ChildItem $env:TEMP -Force -ErrorAction SilentlyContinue)) {
    $size = 0
    if ($f.PSIsContainer) {
        try { $size = (@(Get-ChildItem $f.FullName -Recurse -Force -ErrorAction SilentlyContinue) | Measure-Object Length -Sum).Sum } catch {}
        try { Remove-Item $f.FullName -Recurse -Force -ErrorAction SilentlyContinue } catch {}
    } else {
        try { $size = $f.Length } catch {}
        try { Remove-Item $f.FullName -Force -ErrorAction SilentlyContinue } catch {}
    }
    if ($size) { $freed += $size; $count++ }
}
Write-Host ("Selesai. {0} item dibersihkan, {1:N1} MB dibebaskan." -f $count, ($freed/1MB))
""",
    confirm="Hanya file sementara milik Anda yang akan dihapus.\n\nLanjutkan?",
))

_add(Action(
    "restart_explorer",
    "Restart Explorer",
    "Memuat ulang taskbar/desktop saat File Explorer membeku.",
    body=r"""
Write-Host 'Merestart Windows Explorer...'
taskkill.exe /f /im explorer.exe | Out-Null
Start-Sleep -Milliseconds 1200
Start-Process explorer.exe
Write-Host 'Explorer sudah dijalankan kembali.'
""",
    confirm="Taskbar dan desktop akan berkedip sebentar.\n\nLanjutkan?",
))

_add(Action(
    "power_balanced",
    "Pakai power plan Balanced",
    "Menghindari throttling/instabilitas dari pengaturan daya yang tidak stabil.",
    body=r"powercfg.exe /setactive 381b4222-f694-41f0-9685-ff5bb260df2e; Write-Host 'Power plan diset ke Balanced.'",
    needs_admin=True,
))

# ------------------------------------------------------------ buka pengaturan
_add(Action("open_startup", "Buka Startup Apps", "Kelola program yang berjalan saat boot.",
            kind="open", body="ms-settings:startupapps"))
_add(Action("open_taskmgr", "Buka Task Manager", "Lihat proses, startup impact, dan performa.",
            kind="open", body="taskmgr.exe"))
_add(Action("open_eventvwr", "Buka Event Viewer", "Telusuri log System/Application secara manual.",
            kind="open", body="eventvwr.msc"))
_add(Action("open_reliability", "Buka Reliability Monitor", "Riwayat crash/hang dalam bentuk grafik.",
            kind="open", body="perfmon.exe", args=("/rel",)))
_add(Action("open_devicemgr", "Buka Device Manager", "Cek dan perbarui driver bermasalah.",
            kind="open", body="devmgmt.msc"))
_add(Action("open_services", "Buka Services", "Lihat status layanan Windows.",
            kind="open", body="services.msc"))
_add(Action("open_wu", "Buka Windows Update", "Pasang update dan driver resmi.",
            kind="open", body="ms-settings:windowsupdate"))
_add(Action("open_dfrgui", "Buka Optimize Drives", "Defrag HDD / TRIM SSD.",
            kind="open", body="dfrgui.exe"))
_add(Action("open_mdsched", "Windows Memory Diagnostic", "Uji RAM; komputer akan restart untuk memindai.",
            kind="open", body="mdsched.exe"))
_add(Action("open_power", "Pengaturan Daya & Sleep", "Atur sleep, hibernate, dan rencana daya.",
            kind="open", body="ms-settings:powersleep"))
_add(Action("open_storage", "Buka Storage Sense", "Bersihkan disk otomatis.",
            kind="open", body="ms-settings:storagesense"))
_add(Action("open_diskmgmt", "Buka Disk Management", "Periksa partisi dan kesehatan volume.",
            kind="open", body="diskmgmt.msc"))
_add(Action("open_security", "Buka Windows Security", "Periksa proteksi & riwayat ancaman.",
            kind="open", body="ms-settings:windowsdefender"))
_add(Action("open_temperature", "Tips suhu & kipas", "Panduan membersihkan debu dan thermal paste.",
            kind="open", body="ms-settings:troubleshoot"))


def _write_temp(script: str, prefix: str = "pcdoctor_fix_") -> str:
    path = os.path.join(tempfile.gettempdir(), prefix + uuid.uuid4().hex + ".ps1")
    with open(path, "w", encoding="utf-8-sig", newline="\r\n") as fh:
        fh.write(
            "$ErrorActionPreference='Continue'\n"
            "$ProgressPreference='Continue'\n"
            "$Host.UI.RawUI.WindowTitle='PC Doctor - perbaikan'\n"
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n"
            + script.strip()
            + "\nWrite-Host ''\nWrite-Host '--- selesai. Tutup jendela ini lalu pindai ulang di PC Doctor. ---' -ForegroundColor DarkGray\n"
        )
    return path


def _launch_elevated(script: str, emit) -> bool:
    path = _write_temp(script)
    quoted = path.replace("'", "''")
    wrapper = (
        "Start-Process -FilePath 'powershell.exe' -Verb RunAs "
        "-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','%s')"
        % quoted
    )
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", wrapper],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=45,
            creationflags=_CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        emit("Waktu tunggu UAC habis.")
        return False
    if proc.returncode != 0:
        err = ps._decode(proc.stderr).strip() or "Permintaan hak administrator dibatalkan."
        emit(err.splitlines()[0][:300])
        return False
    emit("Jendela administrator dibuka. Selesaikan proses di sana, lalu pindai ulang.")
    return True


def _open(action: Action, emit) -> bool:
    try:
        if action.args:
            subprocess.Popen([action.body, *action.args], creationflags=_CREATE_NO_WINDOW)
        else:
            os.startfile(action.body)  # type: ignore[attr-defined]
        emit("Membuka %s ..." % action.label.replace("Buka ", ""))
        return True
    except OSError as exc:
        emit("Gagal membuka: %s" % exc)
        return False


def execute(action_id: str, emit) -> bool:
    """Jalankan aksi. ``emit`` menerima baris teks untuk log."""
    action = ACTIONS.get(action_id)
    if action is None:
        emit("Aksi tidak dikenal: %s" % action_id)
        return False

    emit("> " + action.label)
    if action.kind == "open":
        return _open(action, emit)

    if action.window or (action.needs_admin and not is_admin()):
        if action.needs_admin and not is_admin():
            emit("Meminta hak administrator (UAC)...")
        return _launch_elevated(action.body, emit)

    ok = True
    for line in ps.run_ps_stream(action.body):
        if line.strip():
            emit(line.rstrip())
    emit("Selesai: %s" % action.label)
    return ok


def relaunch_as_admin() -> bool:
    """Buka ulang PC Doctor dengan hak administrator."""
    try:
        if getattr(sys, "frozen", False):
            exe = sys.executable
        else:
            exe = sys.executable
        params = " ".join('"%s"' % a for a in sys.argv[1:])
        if not getattr(sys, "frozen", False):
            script = os.path.abspath(sys.argv[0])
            params = '"%s" %s' % (script, params)
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params.strip() or None, None, 1
        )
        return rc > 32
    except Exception:
        return False
