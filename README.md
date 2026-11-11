# PC Doctor

Aplikasi Windows untuk memindai error, bug, dan **penyebab komputer/laptop hang
(tidak merespon)** — lalu menampilkan penyebab yang paling mungkin beserta langkah
solusinya. Semua data diproses lokal di komputer Anda; tidak ada yang diunggah.

![Windows 10/11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D4) ![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)

**Repo:** https://github.com/gigafc2026/pc-doctor

## Masalah yang diselesaikan

Hang sering tidak meninggalkan pesan error yang terlihat. PC Doctor mengumpulkan
bukti dari banyak sumber sekaligus dan mencocokkannya dengan pola penyebab yang
diketahui:

| Sumber data | Yang dicari |
|---|---|
| Event Log (System & Application, 14-45 hari) | BSOD/bugcheck, Event 41/6008 (mati mendadak), Application Hang 1002, crash 1000, WHEA, timeout layanan, error disk |
| Storage / SMART | status disk, error baca/tulis, suhu, wear level, dirty bit, error `disk`/`stornvme`/`Ntfs` |
| WMI/CIM | RAM & pagefile, ruang disk, uptime, model CPU/GPU, fast startup, pending reboot, antivirus, power plan |
| Driver | perangkat bermasalah di Device Manager, driver gagal dimuat |
| Layanan | layanan otomatis yang gagal/macet, timeout 30 detik saat boot |
| Proses | aplikasi yang hang **saat ini**, program startup, proses pemakan RAM |
| Suhu/hardware | event WHEA, throttling CPU, sensor suhu, clock aktual |

## Menjalankan

Butuh Windows 10/11 dan Python 3.10+.

```bat
run.bat
```

atau langsung:

```bat
python app.py
```

Untuk hasil paling lengkap, jalankan **sebagai administrator**
(tombol *Jalankan sebagai Admin* di aplikasi, atau klik kanan `run.bat` →
*Run as administrator*). Tanpa admin, sebagian log keamanan dan `fsutil` tidak
bisa dibaca — aplikasi tetap berjalan dan memberi tahu bagian mana yang terbatas.

### Mode terminal

```bat
python app.py --cli
python app.py --cli --json hasil.json
```

### Membuat file .exe

```bat
build_exe.bat
```

Hasil: `dist\PCDoctor.exe` (satu file, tanpa console).

## Cara membaca hasil

- **Skor kesehatan 0-100** — ringkasan seberapa besar masalah yang ditemukan.
  Kritis memotong 18 poin, perhatian 6, info 1.
- **Kartu temuan** — setiap kartu berisi bukti (event ID + waktu), penyebab yang
  mungkin, dan langkah solusi berurutan. Klik *Penyebab & solusi* untuk membuka.
- **Tindakan otomatis** — hanya ditampilkan bila aman dijalankan dari aplikasi.

## Tindakan yang tersedia

| Tindakan | Efek | Hak admin |
|---|---|---|
| Matikan Fast Startup | `HiberbootEnabled = 0` | ya (UAC) |
| Atur pagefile otomatis | `AutomaticManagedPagefile = true` | ya (UAC) |
| Verifikasi / perbaiki file sistem | `sfc /verifyonly`, `sfc /scannow` | ya (jendela terpisah) |
| Perbaiki image Windows | `DISM /Online /Cleanup-Image /RestoreHealth` | ya |
| Pindai disk | `chkdsk C: /scan` | ya |
| Bersihkan file sementara | isi folder `%TEMP%` pengguna | tidak |
| Restart Explorer | memuat ulang taskbar/desktop | tidak |
| Power plan Balanced | `powercfg /setactive` | ya |
| Buka alat Windows | Event Viewer, Reliability Monitor, Device Manager, Services, Optimize Drives, Memory Diagnostic, dll. | tidak |

Perbaikan yang butuh admin dijalankan di jendela PowerShell terpisah (UAC), agar
Anda melihat progres SFC/DISM secara langsung. Aplikasi tidak pernah menghapus
data pengguna, mengubah partisi, atau mematikan layanan secara massal.

## Laporan

Tombol **Ekspor Laporan** (atau `Ctrl+E`) menyimpan dua file:

- `*.html` — laporan rapi siap dibaca/dicetak, berisi semua bukti & solusi.
- `*.json` — data mentah + temuan, untuk analisis lanjutan.

Hasil pemindaian terakhir juga disimpan otomatis di
`%LOCALAPPDATA%\PCDoctor\scan-terakhir.json`.

## Batasan yang perlu diketahui

- Penyebab hardware seperti RAM rusak, PSU lemah, atau thermal paste kering tidak
  bisa dipastikan dari software. Aplikasi menandai gejalanya (WHEA, bugcheck 0x124,
  Event 41 berulang) dan menyarankan pengujian lanjutan.
- Sensor suhu sering tidak tersedia lewat WMI pada banyak mainboard; bila kosong,
  gunakan HWiNFO sebagai pelengkap.
- Analisis bugcheck memakai kode dari Event 1001, bukan pembacaan dump. Untuk
  analisis dump mendalam, gunakan WinDbg dengan folder `C:\Windows\Minidump`.
- Beberapa event (mis. DCOM 10016, TPM 1801) memang *noise* bawaan Windows dan
  sengaja diabaikan agar hasil tidak penuh false positive.

## Rilis & tanda tangan (code signing)

`build_exe.bat` menghasilkan build cepat tanpa tanda tangan. Untuk rilis lengkap:

```bat
python tools/build_release.py
```

Skrip itu akan membuat ikon aplikasi, menyisipkan metadata versi, membangun
`dist\PCDoctor.exe` (onefile, windowed), **menandatangani** exe, menulis checksum
SHA-256, dan mengemas `dist\PCDoctor-1.0.0-win64.zip`.

### Soal sertifikat

Bila variabel `PCDOCTOR_PFX` tidak diisi, build memakai sertifikat self-signed
`CN=PC Doctor (Self-Signed)` dari `Cert:\CurrentUser\My`:

- integritas file terverifikasi dan exe tidak bisa diubah tanpa merusak tanda tangan;
- **SmartScreen di komputer lain belum tentu memercayainya**, karena penerbitnya
  bukan CA publik.

Untuk menghilangkan peringatan SmartScreen di komputer lain, gunakan sertifikat
code-signing OV/EV dari CA tepercaya:

```bat
set PCDOCTOR_PFX=C:\path\sertifikat.pfx
set PCDOCTOR_PFX_PASSWORD=rahasia
python tools/build_release.py
```

Verifikasi tanda tangan:

```powershell
Get-AuthenticodeSignature .\dist\PCDoctor.exe | Format-List Status, StatusMessage, SignerCertificate
```

Sertifikat publik hasil build self-signed disimpan di `assets\pcdoctor-codesign.cer`
(untuk diperiksa, bukan dipasang otomatis). Menghapus sertifikat lokal:

```powershell
Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object Subject -like '*PC Doctor*' | Remove-Item
```

## Struktur

```
app.py                Titik masuk (GUI / CLI / demo)
pcdoctor/
  checks.py           Kolektor data PowerShell (WMI, event log, SMART)
  ps.py               Runner PowerShell + parser JSON
  analyze.py          Aturan diagnosis + langkah solusi
  actions.py          Registry tindakan perbaikan & eksekusi (UAC)
  report.py           Ekspor HTML/JSON
  ui.py               Antarmuka tkinter (tema gelap)
  theme.py            Warna, font, gaya ttk
run.bat               Jalankan aplikasi
build_exe.bat         Bangun PCDoctor.exe dengan PyInstaller
```

## Keamanan

- Tidak ada koneksi jaringan, telemetri, atau unggahan data.
- Tidak menyimpan password/token; hanya ringkasan diagnostik.
- Semua perubahan sistem memerlukan konfirmasi dan (bila perlu) persetujuan UAC.
