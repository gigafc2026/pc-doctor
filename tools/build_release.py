#!/usr/bin/env python3
"""Bangun rilis PC Doctor: ikon, metadata versi, exe, tanda tangan, checksum, zip.

Pakai:
    python tools/build_release.py

Opsional (sertifikat komersial):
    set PCDOCTOR_PFX=C:\\path\\cert.pfx
    set PCDOCTOR_PFX_PASSWORD=rahasia
    python tools/build_release.py

Tanpa PFX, skrip membuat/memakai sertifikat self-signed "PC Doctor (Self-Signed)"
di CurrentUser\\My. Tanda tangan seperti ini menjaga integritas file, tetapi
belum tentu dipercaya SmartScreen di komputer lain.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
BUILD = ROOT / "build"
DIST = ROOT / "dist"
VERSION = "1.0.0"
APP_NAME = "PCDoctor"


def log(message: str) -> None:
    print(message, flush=True)


# --------------------------------------------------------------------- ikon
def _chunk(tag: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + tag + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))


def _png_icon(size: int) -> bytes:
    half = size * 0.47
    radius = size * 0.215
    bar_w = size * 0.115
    bar_l = size * 0.235
    blue = (76, 141, 255)

    def rounded(px: float, py: float, hx: float, hy: float, rad: float) -> float:
        qx = abs(px) - (hx - rad)
        qy = abs(py) - (hy - rad)
        ax, ay = max(qx, 0.0), max(qy, 0.0)
        return (ax * ax + ay * ay) ** 0.5 + min(max(qx, qy), 0.0) - rad

    raw = bytearray()
    centre = size / 2.0
    for y in range(size):
        raw.append(0)
        for x in range(size):
            px = x + 0.5 - centre
            py = y + 0.5 - centre
            body = min(1.0, max(0.0, 0.5 - rounded(px, py, half, half, radius)))
            if body <= 0:
                raw.extend((0, 0, 0, 0))
                continue
            cross_h = min(1.0, max(0.0, 0.5 - rounded(px, py, bar_l, bar_w, bar_w * 0.5)))
            cross_v = min(1.0, max(0.0, 0.5 - rounded(px, py, bar_w, bar_l, bar_w * 0.5)))
            cross = max(cross_h, cross_v)
            r = int(blue[0] * (1 - cross) + 255 * cross)
            g = int(blue[1] * (1 - cross) + 255 * cross)
            b = int(blue[2] * (1 - cross) + 255 * cross)
            raw.extend((r, g, b, int(body * 255)))
    header = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", header)
            + _chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + _chunk(b"IEND", b""))


def make_icon(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    png = _png_icon(256)
    entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png), 22)
    path.write_bytes(struct.pack("<HHH", 0, 1, 1) + entry + png)
    log("ikon dibuat: %s (%d byte)" % (path, path.stat().st_size))


# --------------------------------------------------------------- versi exe
def make_version_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    parts = tuple(int(p) for p in VERSION.split(".")) + (0,) * (4 - len(VERSION.split(".")))
    path.write_text(
        """VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=%(v)s, prodvers=%(v)s, mask=0x3f, flags=0x0, OS=0x40004,
    fileType=0x1, subtype=0x0, date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable('040904B0', [
        StringStruct('CompanyName', 'PC Doctor'),
        StringStruct('FileDescription', 'PC Doctor - Pemindai Error, Bug & Hang Windows'),
        StringStruct('FileVersion', '%(ver)s'),
        StringStruct('InternalName', 'PCDoctor'),
        StringStruct('LegalCopyright', 'PC Doctor'),
        StringStruct('OriginalFilename', 'PCDoctor.exe'),
        StringStruct('ProductName', 'PC Doctor'),
        StringStruct('ProductVersion', '%(ver)s')
      ])
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""" % {"v": parts, "ver": VERSION + ".0"}, encoding="utf-8")
    log("metadata versi: %s" % path)


# ------------------------------------------------------------------ signing
_SIGN_PS = r"""
$ErrorActionPreference = 'Stop'
$exe = '%(exe)s'
$cert = $null
$selfSigned = 0
if ($env:PCDOCTOR_PFX -and (Test-Path $env:PCDOCTOR_PFX)) {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
        $env:PCDOCTOR_PFX, $env:PCDOCTOR_PFX_PASSWORD)
    Write-Output 'SOURCE=pfx'
} else {
    $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
            Where-Object { $_.Subject -like '*PC Doctor*' } | Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert `
            -Subject 'CN=PC Doctor (Self-Signed), O=PC Doctor' `
            -FriendlyName 'PC Doctor Code Signing (Self-Signed)' `
            -CertStoreLocation Cert:\CurrentUser\My -KeyUsage DigitalSignature `
            -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(3)
        Write-Output 'CREATED=1'
    }
    $selfSigned = 1
    Write-Output 'SOURCE=self-signed'
    try { Export-Certificate -Cert $cert -FilePath '%(cer)s' -Force | Out-Null } catch {}
}
Write-Output ('SUBJECT=' + $cert.Subject)
Write-Output ('THUMBPRINT=' + $cert.Thumbprint)
Write-Output ('SELFSIGNED=' + $selfSigned)
$sig = $null
try {
    $sig = Set-AuthenticodeSignature -FilePath $exe -Certificate $cert `
        -HashAlgorithm SHA256 -TimestampServer 'http://timestamp.digicert.com' -ErrorAction Stop
    Write-Output 'TIMESTAMP=1'
} catch {
    $sig = Set-AuthenticodeSignature -FilePath $exe -Certificate $cert -HashAlgorithm SHA256
    Write-Output 'TIMESTAMP=0'
}
Write-Output ('STATUS=' + $sig.Status)
Write-Output ('MESSAGE=' + $sig.StatusMessage)
$check = Get-AuthenticodeSignature -FilePath $exe
Write-Output ('VERIFY=' + $check.Status)
if ($check.SignerCertificate) { Write-Output ('SIGNER=' + $check.SignerCertificate.Subject) }
"""


def sign(exe: Path) -> dict:
    cer = ASSETS / "pcdoctor-codesign.cer"
    script = _SIGN_PS % {"exe": str(exe).replace("'", "''"),
                         "cer": str(cer).replace("'", "''")}
    handle = tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False,
                                         encoding="utf-8-sig", newline="\r\n")
    try:
        handle.write(script)
        handle.close()
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", handle.name],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
    finally:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
    result = {}
    for line in (proc.stdout or "").splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            result[key.strip()] = value.strip()
    result["_stderr"] = (proc.stderr or "").strip()
    return result


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --------------------------------------------------------------------- main
def main() -> int:
    os.chdir(ROOT)
    DIST.mkdir(exist_ok=True)
    log("== PC Doctor release build v%s ==" % VERSION)

    icon = ASSETS / "pcdoctor.ico"
    make_icon(icon)
    version_file = BUILD / "version_info.txt"
    make_version_file(version_file)

    log("menjalankan PyInstaller...")
    cmd = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--onefile", "--windowed", "--name", APP_NAME,
        "--icon", str(icon), "--version-file", str(version_file),
        "--hidden-import", "pcdoctor.ui", "--hidden-import", "pcdoctor.cli",
        "app.py",
    ]
    build = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace")
    if build.returncode != 0:
        log("BUILD GAGAL")
        log((build.stderr or build.stdout or "")[-2500:])
        return 1
    exe = DIST / (APP_NAME + ".exe")
    if not exe.exists():
        log("exe tidak ditemukan setelah build")
        return 1
    log("exe: %s (%.1f MB)" % (exe, exe.stat().st_size / (1024 * 1024)))

    log("menandatangani exe...")
    info = sign(exe)
    for key in ("SOURCE", "SUBJECT", "THUMBPRINT", "SIGNED", "STATUS", "MESSAGE",
                "VERIFY", "SIGNER", "TIMESTAMP"):
        if key in info:
            log("  %-10s %s" % (key, info[key]))
    if info.get("_stderr"):
        log("  stderr: " + info["_stderr"][:400])

    digest = sha256(exe)
    (DIST / (APP_NAME + ".exe.sha256")).write_text(
        "%s  %s.exe\n" % (digest, APP_NAME), encoding="utf-8")
    log("sha256: " + digest)

    cer = ASSETS / "pcdoctor-codesign.cer"
    zip_path = DIST / ("PCDoctor-%s-win64.zip" % VERSION)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(exe, exe.name)
        zf.write(ROOT / "README.md", "README.md")
        zf.write(DIST / (APP_NAME + ".exe.sha256"), APP_NAME + ".exe.sha256")
        if cer.exists():
            zf.write(cer, cer.name)
    log("zip: %s (%.1f MB)" % (zip_path, zip_path.stat().st_size / (1024 * 1024)))

    signed = bool(info.get("SIGNER"))
    log("")
    log("Selesai. Tanda tangan: %s" % ("ADA" if signed else "TIDAK ADA"))
    if info.get("SELFSIGNED") == "1":
        log("Catatan: sertifikat self-signed — integritas terverifikasi, "
            "tetapi belum dipercaya SmartScreen di komputer lain.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
