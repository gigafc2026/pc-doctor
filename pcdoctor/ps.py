"""Runner PowerShell: menjalankan skrip diagnostik dan mengambil hasil JSON.

Semua skrip ditulis ke file .ps1 sementara (UTF-8 BOM) lalu dijalankan dengan
Windows PowerShell 5.1 yang selalu tersedia di Windows 10/11. Tidak ada
dependency eksternal.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import uuid

SENTINEL = "__PCDOCTOR_JSON__"

_CREATE_NO_WINDOW = 0x08000000

_HEADER = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
function Emit($obj) {
    $json = $obj | ConvertTo-Json -Depth 12 -Compress
    [Console]::Out.WriteLine("__PCDOCTOR_JSON__" + $json)
}
function SafeDate($d) {
    if ($null -eq $d) { return $null }
    try { return ([datetime]$d).ToString('yyyy-MM-dd HH:mm:ss') } catch { return $null }
}
"""


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "utf-16-le", "cp1252"):
        try:
            text = raw.decode(enc)
            if text.count("\x00") > len(text) // 4:
                continue
            return text
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def run_powershell(script: str, timeout: int = 150) -> dict:
    """Jalankan skrip PowerShell, kembalikan dict hasil JSON.

    Kunci ``__error__`` dipakai bila skrip gagal atau hasil tidak terbaca.
    """
    path = os.path.join(
        tempfile.gettempdir(), "pcdoctor_%s.ps1" % uuid.uuid4().hex
    )
    body = _HEADER + "\n" + script.strip() + "\n"
    with open(path, "w", encoding="utf-8-sig", newline="\r\n") as fh:
        fh.write(body)
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return {"__error__": "Skrip diagnostik melebihi batas waktu (%ss)." % timeout}
    except OSError as exc:
        return {"__error__": "PowerShell tidak dapat dijalankan: %s" % exc}
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

    out = _decode(proc.stdout)
    payload = None
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line.startswith(SENTINEL):
            payload = line[len(SENTINEL):]
            break
    if payload is None:
        err = _decode(proc.stderr).strip()
        if not err:
            err = "Tidak ada data yang dikembalikan PowerShell."
        return {"__error__": err.splitlines()[0][:400]}
    try:
        data = json.loads(payload)
    except json.JSONDecodeError:
        return {"__error__": "Hasil PowerShell tidak valid (JSON rusak)."}
    if not isinstance(data, dict):
        return {"__error__": "Hasil PowerShell tidak sesuai format."}
    return data


def run_ps_stream(script: str):
    """Generator yang menghasilkan baris output PowerShell secara real-time."""
    path = os.path.join(
        tempfile.gettempdir(), "pcdoctor_%s.ps1" % uuid.uuid4().hex
    )
    with open(path, "w", encoding="utf-8-sig", newline="\r\n") as fh:
        fh.write(_HEADER + "\n" + script.strip() + "\n")
    proc = None
    try:
        proc = subprocess.Popen(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
        )
        assert proc.stdout is not None
        for raw in proc.stdout:
            yield _decode(raw).rstrip("\r\n")
        proc.wait()
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
        try:
            os.remove(path)
        except OSError:
            pass


def as_list(value) -> list:
    """ConvertTo-Json mengubah array 1 elemen menjadi objek; normalkan di sini."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]
