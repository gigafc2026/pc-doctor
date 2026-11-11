"""Mesin analisis: mengubah data mentah menjadi temuan + langkah solusi."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime

from .theme import CATEGORY_LABELS, CATEGORY_ORDER

BUGCHECK = {
    0x116: ("VIDEO_TDR_FAILURE", "GPU/driver grafis berhenti merespons dan Windows gagal memulihkannya."),
    0x117: ("VIDEO_TDR_TIMEOUT_DETECTED", "Driver grafis tidak merespons tepat waktu."),
    0x9F: ("DRIVER_POWER_STATE_FAILURE", "Driver tidak mendukung transisi daya (sleep/hibernate)."),
    0x1A: ("MEMORY_MANAGEMENT", "Manajemen memori menemukan struktur data rusak; RAM atau driver."),
    0x50: ("PAGE_FAULT_IN_NONPAGED_AREA", "Akses memori ke alamat tidak valid; RAM/driver/disk."),
    0x7E: ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "Thread sistem melempar exception; driver bermasalah."),
    0xD1: ("DRIVER_IRQL_NOT_LESS_OR_EQUAL", "Driver mengakses memori dengan IRQL salah."),
    0x3B: ("SYSTEM_SERVICE_EXCEPTION", "Rutin sistem gagal; sering karena driver atau file sistem rusak."),
    0xEF: ("CRITICAL_PROCESS_DIED", "Proses inti Windows berhenti; sistem harus restart."),
    0x124: ("WHEA_UNCORRECTABLE_ERROR", "Hardware melaporkan error tak terkoreksi (CPU/RAM/PCIe)."),
    0x101: ("CLOCK_WATCHDOG_TIMEOUT", "CPU core berhenti merespons; firmware/overclock/VRM."),
    0x139: ("KERNEL_SECURITY_CHECK_FAILURE", "Struktur kernel rusak; driver atau memori."),
    0x1E: ("KMODE_EXCEPTION_NOT_HANDLED", "Driver kernel melempar exception tak tertangani."),
    0x7A: ("KERNEL_DATA_INPAGE_ERROR", "Halaman memori gagal dibaca dari disk; disk/kabel/pagefile."),
    0xF4: ("CRITICAL_OBJECT_TERMINATION", "Proses/thread penting berhenti mendadak."),
    0x9C: ("MACHINE_CHECK_EXCEPTION", "CPU melaporkan error hardware fatal."),
    0xC2: ("BAD_POOL_CALLER", "Driver salah memakai memori pool."),
    0xC4: ("DRIVER_VERIFIER_DETECTED_VIOLATION", "Driver melanggar aturan kernel (terdeteksi verifier)."),
    0xA0: ("INTERNAL_POWER_ERROR", "Kegagalan pada manajemen daya/hibernasi."),
    0x133: ("DPC_WATCHDOG_VIOLATION", "DPC terlalu lama; driver storage/GPU/firmware."),
    0x1: ("APC_INDEX_MISMATCH", "Driver tidak seimbang saat masuk/keluar kernel."),
    0x4E: ("PFN_LIST_CORRUPT", "Daftar halaman memori rusak; RAM."),
    0xA: ("IRQL_NOT_LESS_OR_EQUAL", "Driver mengakses memori pada IRQL tinggi."),
}

BUGCHECK_STEPS = {
    0x116: [
        "Instal ulang driver GPU memakai versi resmi terbaru (sebaiknya bersihkan dulu dengan DDU di Safe Mode).",
        "Cek suhu GPU saat bermain/render; bersihkan kipas dan pastikan aliran udara baik.",
        "Matikan overclock GPU/VRAM dan coba turunkan sedikit clock jika tetap terjadi.",
        "Uji dengan GPU lain bila tersedia, atau matikan akselerasi hardware di browser/aplikasi.",
    ],
    0x124: [
        "Perbarui BIOS/UEFI dan driver chipset dari situs resmi motherboard.",
        "Matikan overclock/XMP sementara untuk menguji stabilitas.",
        "Jalankan Windows Memory Diagnostic (mdsched) dan cek suhu CPU.",
    ],
    0x7A: [
        "Periksa kabel SATA/power disk dan ganti port SATA.",
        "Jalankan chkdsk C: /scan lalu chkdsk C: /f (jadwalkan saat restart).",
        "Ganti disk bila SMART mulai menunjukkan error baca/tulis.",
    ],
    0x9F: [
        "Perbarui driver chipset, GPU, LAN/WiFi, dan storage.",
        "Matikan Fast Startup serta hibernate, lalu uji sleep/wake.",
    ],
    0x1A: [
        "Jalankan Windows Memory Diagnostic dan uji satu per satu keping RAM.",
        "Perbarui driver GPU dan storage; cek file sistem dengan SFC/DISM.",
    ],
}

EXC_MAP = {
    "0xc0000374": "heap corruption (memori aplikasi rusak)",
    "0xc0000005": "access violation (akses memori ilegal)",
    "0xe0434352": "exception .NET",
    "0xc0000409": "stack buffer overrun",
    "0xc0000602": "fail fast exception",
    "0x80000003": "breakpoint",
}

DISK_IDS = {
    7: "Bad block pada disk",
    11: "Driver mendeteksi kesalahan controller",
    15: "Perangkat tidak siap (timeout)",
    51: "Kesalahan I/O saat paging",
    129: "Controller disk di-reset karena timeout",
    140: "Operasi disk timeout (device not ready)",
    153: "Operasi I/O diulang (retry)",
    157: "Disk terlepas mendadak (surprise removal)",
}

BENIGN_SERVICE = (
    "updat", "googleupdater", "brave", "gpsvc", "tpm", "mapsbroker", "sppsvc",
    "stisvc", "waasmedic", "camsvc", "licensemanager", "tokenbroker", "clipsvc",
    "dosvc", "defragsvc", "wsearch", "sysmain", "storsvc", "shellhwdetection",
    "devicepicker", "printnotify", "wercplsupport", "swprv", "vss", "wisvc",
    "messagingservice", "walletservice", "captureservice", "installservice",
    "wuauserv", "bits", "trustedinstaller", "smbdirect", "perfhost", "sdiagnhost",
    "remoteregistry", "wuq", "commerce", "sharedreality", "spooler",
)

NOISE_IGNORE_PROV = (
    "tpm-wmi", "distributedcom", "windowsupdateclient", "kernel-processor-power",
    "kernel-power", "volmgr", "ntfs", "kernel-boot", "kernel-pnp", "kernel-general",
    "eventlog", "application hang", "application error", "wer-systemerrorreporting",
    "service control manager", "windows-defender", "kernel-eventtracing",
    "security-sp-pp", "deviceinventory", "kernel-shimengine",
)
NOISE_IGNORE_IDS = {7040, 7045, 7036, 10016, 10005, 98, 161, 162, 1801, 6005, 6006, 6013, 109, 125, 172, 577, 42, 107}


@dataclass
class Finding:
    id: str
    severity: str
    category: str
    title: str
    summary: str = ""
    cause: str = ""
    steps: list = field(default_factory=list)
    actions: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    count: int = 0
    last: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity_label"] = {
            "critical": "KRITIS", "warning": "PERHATIAN", "info": "INFO", "ok": "BAIK",
        }[self.severity]
        data["category_label"] = CATEGORY_LABELS.get(self.category, self.category)
        return data


@dataclass
class Analysis:
    findings: list
    score: int
    grade: str
    counts: dict
    generated_at: str
    admin: bool
    system_summary: list
    notes: list = field(default_factory=list)


def _pretty(ts: str) -> str:
    if not ts:
        return "-"
    try:
        return datetime.strptime(str(ts)[:19], "%Y-%m-%d %H:%M:%S").strftime("%d %b %Y %H:%M")
    except ValueError:
        return str(ts)[:16]


def _list(value) -> list:
    if not value:
        return []
    return value if isinstance(value, list) else [value]


def _grade(score: int) -> str:
    if score >= 85:
        return "Sehat"
    if score >= 70:
        return "Cukup baik"
    if score >= 50:
        return "Perlu perhatian"
    return "Bermasalah"


class Analyzer:
    def __init__(self, data: dict, admin: bool = False):
        self.data = data or {}
        self.admin = admin
        self.findings: list[Finding] = []
        self.notes: list[str] = []
        system = self.data.get("system") or {}
        self.sys = system if "__error__" not in system else {}
        self.computer = self.sys.get("computer") or {}
        self.os = self.sys.get("os") or {}
        self.cpu = self.sys.get("cpu") or {}
        self.disk = self.data.get("disk") or {}
        self.events = self._dedupe(_list((self.data.get("events") or {}).get("events")))
        self.hangs = _list((self.data.get("events") or {}).get("hangs"))
        self.crashes = _list((self.data.get("events") or {}).get("crashes"))
        self.drivers = self.data.get("drivers") or {}
        self.services = self.data.get("services") or {}
        self.startup = self.data.get("startup") or {}
        self.thermal = self.data.get("thermal") or {}

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _dedupe(events: list) -> list:
        seen, out = set(), []
        for e in events:
            if not isinstance(e, dict):
                continue
            key = (e.get("prov"), e.get("id"), e.get("t"))
            if key in seen:
                continue
            seen.add(key)
            out.append(e)
        return out

    def ev(self, provider_token: str, event_id: int) -> list:
        token = provider_token.lower()
        found = [
            e for e in self.events
            if e.get("id") == event_id and token in str(e.get("prov") or "").lower()
        ]
        return sorted(found, key=lambda x: str(x.get("t") or ""), reverse=True)

    def add(self, **kwargs) -> Finding:
        finding = Finding(**kwargs)
        self.findings.append(finding)
        return finding

    def _ok(self, key, category, title, summary="", evidence=None):
        self.add(id="ok_" + key, severity="ok", category=category, title=title,
                 summary=summary, evidence=evidence or [])

    # ------------------------------------------------------------------- main
    def run(self) -> Analysis:
        for rule in (
            self._rule_bsod, self._rule_power_loss, self._rule_hangs,
            self._rule_app_crashes, self._rule_live_hang,
            self._rule_disk_io, self._rule_disk_health, self._rule_hdd_boot,
            self._rule_services, self._rule_drivers, self._rule_memory,
            self._rule_pagefile, self._rule_fast_startup, self._rule_pending_reboot,
            self._rule_startup_load, self._rule_gpu_driver, self._rule_av,
            self._rule_whea, self._rule_thermal, self._rule_uptime,
            self._rule_secure_boot, self._rule_noise, self._rule_failed_checks,
            self._rule_deep_scan, self._rule_ok_state,
        ):
            try:
                rule()
            except Exception as exc:  # satu aturan gagal tidak boleh menghentikan analisis
                self.notes.append("Aturan %s gagal: %s" % (rule.__name__, exc))

        rank = {"critical": 0, "warning": 1, "info": 2, "ok": 3}
        cat_rank = {c: i for i, c in enumerate(CATEGORY_ORDER)}
        self.findings.sort(key=lambda f: (rank[f.severity], cat_rank.get(f.category, 9),
                                          -f.count, f.title))
        counts = {"critical": 0, "warning": 0, "info": 0, "ok": 0}
        score = 100
        for f in self.findings:
            counts[f.severity] += 1
            score -= {"critical": 18, "warning": 6, "info": 1, "ok": 0}[f.severity]
        score = max(3, min(100, score))
        return Analysis(
            findings=self.findings,
            score=score,
            grade=_grade(score),
            counts=counts,
            generated_at=datetime.now().strftime("%d %b %Y %H:%M"),
            admin=self.admin,
            system_summary=build_summary(self.data),
            notes=self.notes,
        )

    # ------------------------------------------------------------------ crash
    def _rule_bsod(self):
        bsod = self.ev("WER-SystemErrorReporting", 1001)
        if not bsod:
            return
        codes, dumps, evidence = [], [], []
        for e in bsod[:8]:
            msg = str(e.get("msg") or "")
            match = re.search(r"bugcheck was:\s*(0x[0-9a-fA-F]+)", msg)
            code = None
            if match:
                code = int(match.group(1), 16)
                if code not in codes:
                    codes.append(code)
            dump = re.search(r"([A-Za-z]:\\[^\s]+\.dmp)", msg)
            if dump:
                dumps.append(dump.group(1))
            evidence.append("BSOD %s%s" % (
                ("0x%x " % code) if code else "", "pada " + _pretty(e.get("t"))))
        primary = codes[0] if codes else 0
        name, hint = BUGCHECK.get(primary, ("KODE 0x%x" % primary if primary else "tidak diketahui",
                                            "Kode bugcheck ini tidak umum; analisis dump diperlukan."))
        evidence = evidence[:5]
        if dumps:
            evidence.append("Dump: " + dumps[0])
        if len(bsod) > 1:
            evidence.append("Total %d blue screen dalam 30 hari terakhir" % len(bsod))
        steps = list(BUGCHECK_STEPS.get(primary, []))
        steps += [
            "Buka Reliability Monitor untuk melihat pola waktu dan aplikasi pemicunya.",
            "Jalankan verifikasi file sistem (SFC) lalu DISM untuk menyingkirkan kerusakan Windows.",
            "Uji RAM dengan Windows Memory Diagnostic; bila perlu satu keping per satu keping.",
            "Perbarui BIOS/UEFI, driver chipset, GPU, dan storage ke versi resmi.",
        ]
        self.add(
            id="bsod", severity="critical", category="stability",
            title="Blue Screen (BSOD) terdeteksi: 0x%x %s" % (primary, name) if primary
            else "Blue Screen (BSOD) terdeteksi",
            summary="%d blue screen dalam 30 hari terakhir. Kode terakhir 0x%x (%s)." % (len(bsod), primary, name)
            if primary else "%d blue screen dalam 30 hari terakhir." % len(bsod),
            cause=hint,
            steps=steps, evidence=evidence, count=len(bsod),
            last=_pretty(bsod[0].get("t")),
            actions=["sfc_scan", "open_reliability", "open_mdsched"],
        )

    def _rule_power_loss(self):
        kp41 = self.ev("Kernel-Power", 41)
        shutdowns = self.ev("EventLog", 6008)
        bsod_count = len(self.ev("WER-SystemErrorReporting", 1001))
        total = max(len(kp41), len(shutdowns))
        if total == 0:
            return
        extra = total - bsod_count
        if extra < 1:
            return
        evidence = ["Restart paksa pada " + _pretty(e.get("t")) for e in (kp41 or shutdowns)[:extra]]
        if bsod_count == 0:
            evidence.append("Tidak ada dump BSOD — sistem membeku total atau listrik terputus")
        self.add(
            id="power_loss", severity="critical" if total >= 2 else "warning",
            category="stability",
            title="Sistem mati/restart mendadak tanpa shutdown normal",
            summary="%d kejadian Event 41/6008 dalam 30 hari%s." % (
                extra, " di luar crash BSOD" if bsod_count else ""),
            cause="Windows tidak sempat shutdown dengan bersih: listrik putus, PSU/adaptor lemah, "
                  "overheat, driver crash, atau tombol power ditekan saat sistem hang.",
            steps=[
                "Matikan Fast Startup (tombol perbaikan tersedia) agar shutdown tidak melewati proses normal.",
                "Cek suhu CPU/GPU saat beban tinggi; bersihkan debu dan pastikan kipas berputar.",
                "Untuk desktop: periksa kabel daya 24-pin/CPU, dan pertimbangkan PSU yang lebih baik.",
                "Untuk laptop: cek adaptor, baterai, dan port charger.",
                "Jalankan Windows Memory Diagnostic dan perbarui driver chipset/GPU.",
                "Bila sering mati mendadak saat idle, uji dengan power plan Balanced dan matikan overclock.",
            ],
            evidence=evidence, count=extra, last=_pretty((kp41 or shutdowns)[0].get("t")),
            actions=["fast_startup_off", "open_power", "open_mdsched"],
        )

    # ------------------------------------------------------------------- hang
    def _rule_hangs(self):
        if not self.hangs:
            return
        apps = {}
        for item in self.hangs:
            msg = str(item.get("msg") or "")
            match = re.search(r"The program (.+?) version", msg)
            app = match.group(1).strip() if match else "Aplikasi tidak dikenal"
            entry = apps.setdefault(app, {"count": 0, "last": ""})
            entry["count"] += 1
            if str(item.get("t") or "") > entry["last"]:
                entry["last"] = str(item.get("t") or "")
        ordered = sorted(apps.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
        evidence = ["%s — %dx (terakhir %s)" % (name, info["count"], _pretty(info["last"]))
                    for name, info in ordered[:6]]
        shell = [n for n, _ in ordered[:3] if n.lower() in (
            "explorer.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
            "searchhost.exe", "dwm.exe")]
        steps = [
            "Perbarui aplikasi yang paling sering hang ke versi terbaru.",
            "Matikan hardware acceleration dan add-on/ekstensi pada aplikasi tersebut.",
            "Cek Task Manager saat hang: apakah Disk/CPU 100% atau memori penuh.",
            "Jalankan SFC dan DISM untuk memastikan komponen Windows tidak rusak.",
        ]
        if shell:
            steps.insert(0, "Hang pada komponen shell (%s): perbarui driver GPU, "
                            "restart Explorer, lalu cek ekstensi shell pihak ketiga." % ", ".join(shell))
        steps.append("Bila hang selalu terjadi pada file/folder tertentu, periksa disk: "
                     "jalankan chkdsk /scan dan cek SMART.")
        self.add(
            id="app_hang", severity="warning", category="hang",
            title="Aplikasi sering berhenti merespon (Not Responding)",
            summary="%d kejadian hang pada %d aplikasi dalam 45 hari terakhir." % (len(self.hangs), len(apps)),
            cause="Aplikasi menunggu I/O disk/jaringan yang lambat, driver yang tidak merespons, "
                  "add-in bermasalah, atau memori/GPU yang kehabisan sumber daya.",
            steps=steps, evidence=evidence, count=len(self.hangs),
            last=_pretty(ordered[0][1]["last"]),
            actions=["open_reliability", "open_taskmgr", "sfc_verify"],
        )

    def _rule_app_crashes(self):
        if not self.crashes:
            return
        apps, evidence, codes = {}, [], []
        for item in self.crashes:
            msg = str(item.get("msg") or "")
            name = re.search(r"Faulting application name: (.+?), version", msg)
            code = re.search(r"Exception code: (0x[0-9a-fA-F]+)", msg)
            key = name.group(1).strip() if name else "Aplikasi tidak dikenal"
            apps[key] = apps.get(key, 0) + 1
            if code and code.group(1).lower() not in codes:
                codes.append(code.group(1).lower())
        for key, num in sorted(apps.items(), key=lambda kv: -kv[1])[:6]:
            evidence.append("%s — %dx" % (key, num))
        if codes:
            evidence.append("Kode exception: " + ", ".join(
                "%s (%s)" % (c, EXC_MAP.get(c, "tidak dikenal")) for c in codes[:4]))
        self.add(
            id="app_crash", severity="warning", category="stability",
            title="Aplikasi crash berulang",
            summary="%d crash aplikasi dalam 45 hari terakhir (%d aplikasi berbeda)." % (len(self.crashes), len(apps)),
            cause="Bug aplikasi, add-in, aksesori .NET/Visual C++ rusak, atau memori yang tidak stabil.",
            steps=[
                "Perbarui aplikasi yang crash; pasang ulang bila perlu.",
                "Pasang ulang Microsoft Visual C++ Redistributable dan .NET Runtime terbaru.",
                "Jalankan SFC dan DISM untuk memastikan DLL sistem tidak rusak.",
                "Bila banyak aplikasi berbeda crash bersamaan, uji RAM dan cek suhu.",
            ],
            evidence=evidence, count=len(self.crashes),
            actions=["sfc_scan", "open_wu", "open_eventvwr"],
        )

    def _rule_live_hang(self):
        stuck = _list(self.startup.get("not_responding"))
        if not stuck:
            return
        evidence = ["%s (PID %s) — %s MB%s" % (
            s.get("name"), s.get("id"), s.get("ram_mb"),
            (" — \"%s\"" % s.get("title")) if s.get("title") else "") for s in stuck[:6]]
        self.add(
            id="live_hang", severity="warning", category="hang",
            title="Ada aplikasi yang sedang hang saat pemindaian",
            summary="%d proses dilaporkan tidak merespon sekarang." % len(stuck),
            cause="Proses menunggu operasi yang tidak selesai (disk, jaringan, driver, atau dialog tersembunyi).",
            steps=[
                "Tunggu 30-60 detik; bila tetap, buka Task Manager dan akhiri proses tersebut.",
                "Lihat kolom Disk di Task Manager: angka mendekati 100% menandakan masalah storage.",
                "Bila yang hang adalah Settings/Explorer, restart Explorer dari tombol perbaikan.",
                "Periksa kesehatan disk (SMART) dan perbarui driver storage/GPU.",
            ],
            evidence=evidence, count=len(stuck),
            actions=["restart_explorer", "open_taskmgr", "chkdsk_scan"],
        )

    # -------------------------------------------------------------- storage
    def _rule_disk_io(self):
        events = _list(self.disk.get("events"))
        groups = {}
        for e in events:
            prov = str(e.get("prov") or "").lower()
            eid = e.get("id")
            label = None
            if "ntfs" in prov:
                if eid in (55, 130, 131, 137, 140):
                    label = "Kerusakan struktur filesystem (NTFS)"
            elif "stor" in prov or prov in ("disk", "volmgr"):
                label = DISK_IDS.get(eid)
            if not label:
                continue
            key = (prov, eid, label)
            entry = groups.setdefault(key, {"count": 0, "last": "", "msg": ""})
            entry["count"] += 1
            if str(e.get("t") or "") > entry["last"]:
                entry["last"] = str(e.get("t") or "")
                entry["msg"] = str(e.get("msg") or "")[:180]
        if not groups:
            return
        evidence = ["%s (ID %s, %s) — %dx, terakhir %s" % (
            label, eid, prov, entry["count"], _pretty(entry["last"]))
            for (prov, eid, label), entry in sorted(groups.items(), key=lambda kv: -kv[1]["count"])[:6]]
        sample = next((v["msg"] for v in groups.values() if v["msg"]), "")
        if sample:
            evidence.append("Pesan: " + sample)
        self.add(
            id="disk_io", severity="critical", category="disk",
            title="Error baca/tulis disk terdeteksi",
            summary="%d kejadian error storage dalam 30 hari terakhir." % sum(v["count"] for v in groups.values()),
            cause="Disk/SSD mengalami timeout, bad sector, kabel atau port SATA longgar, "
                  "atau firmware/driver storage bermasalah. Inilah penyebab paling umum "
                  "Windows membeku (disk 100% tanpa respons).",
            steps=[
                "SEGERA cadangkan data penting ke disk eksternal.",
                "Jalankan chkdsk C: /scan, lalu chkdsk C: /f (dijadwalkan saat restart).",
                "Matikan komputer, periksa/ganti kabel SATA dan pindahkan ke port lain.",
                "Cek SMART disk; bila ada bad sector atau error tulis, ganti disk.",
                "Perbarui firmware SSD/HDD dan driver chipset SATA dari situs vendor.",
            ],
            evidence=evidence,
            count=sum(v["count"] for v in groups.values()),
            actions=["chkdsk_scan", "open_diskmgmt", "sfc_scan"],
        )

    def _rule_disk_health(self):
        disks = _list(self.disk.get("disks"))
        if not disks:
            return
        bad, warn, evidence = [], [], []
        for d in disks:
            name = str(d.get("name") or "Disk")
            health = str(d.get("health") or "")
            op = str(d.get("op") or "")
            if health and health.lower() != "healthy":
                bad.append(name)
                evidence.append("%s — status kesehatan: %s" % (name, health))
            elif op and op.lower() not in ("ok", "online"):
                warn.append(name)
                evidence.append("%s — status operasional: %s" % (name, op))
            wear = d.get("wear")
            if isinstance(wear, (int, float)) and wear >= 80:
                warn.append(name)
                evidence.append("%s — wear level %d%%" % (name, wear))
            temp = d.get("temp")
            if isinstance(temp, (int, float)) and temp >= 60:
                warn.append(name)
                evidence.append("%s — suhu %d°C" % (name, temp))
            for field_name, label in (("read_err", "error baca"), ("write_err", "error tulis")):
                val = d.get(field_name)
                if isinstance(val, (int, float)) and val > 0:
                    warn.append(name)
                    evidence.append("%s — %s: %s" % (name, label, val))
        for disk in _list(self.disk.get("smart")):
            if disk.get("predict"):
                bad.append(str(disk.get("name") or "disk"))
                evidence.append("SMART memprediksi kegagalan: %s" % disk.get("name"))
        for volume in _list(self.disk.get("volumes")):
            health = str(volume.get("health") or "")
            if health and health.lower() != "healthy":
                warn.append("volume " + str(volume.get("letter")))
                evidence.append("Volume %s: %s" % (volume.get("letter"), health))
        dirty = str(self.disk.get("dirty") or "")
        if "dirty" in dirty.lower() and "not" not in dirty.lower() and "tidak" not in dirty.lower():
            warn.append("C:")
            evidence.append("Dirty bit aktif pada C: (filesystem butuh pemeriksaan)")

        if bad:
            self.add(
                id="disk_health", severity="critical", category="disk",
                title="Disk melaporkan masalah kesehatan",
                summary="%d disk bermasalah. Risiko kehilangan data." % len(bad),
                cause="Media penyimpanan mendeteksi kerusakan fisik atau prediksi kegagalan.",
                steps=[
                    "Cadangkan data sekarang juga; jangan menunggu.",
                    "Ganti disk yang bermasalah (SSD/HDD baru), lalu kloning atau instal ulang.",
                    "Setelah penggantian, cek kabel/port dan pastikan suhu disk wajar.",
                ],
                evidence=evidence, count=len(bad), actions=["open_diskmgmt"],
            )
        elif warn:
            self.add(
                id="disk_warn", severity="warning", category="disk",
                title="Perhatian pada kesehatan disk",
                summary=", ".join(sorted(set(warn))[:4]),
                cause="Disk masih bekerja tetapi menunjukkan tanda aus, suhu tinggi, atau error I/O.",
                steps=[
                    "Cadangkan data penting secara berkala.",
                    "Jalankan chkdsk /scan dan cek SMART dengan aplikasi vendor (CrystalDiskInfo).",
                    "Pastikan ventilasi dan suhu disk baik; ganti disk bila error bertambah.",
                ],
                evidence=evidence, actions=["chkdsk_scan", "open_diskmgmt"],
            )

    def _rule_hdd_boot(self):
        disks = _list(self.disk.get("disks"))
        boot = str(self.disk.get("boot_disk") or "")
        if not disks or not boot:
            return
        target = next((d for d in disks if str(d.get("name")) == boot), None)
        if not target or "hdd" not in str(target.get("media") or "").lower():
            return
        self.add(
            id="hdd_boot", severity="warning", category="perf",
            title="Windows berjalan di hard disk HDD",
            summary="%s (%s GB) adalah disk sistem." % (boot, target.get("size_gb")),
            cause="HDD memiliki waktu akses acak 50-100x lebih lambat dari SSD. Saat Windows, "
                  "antivirus, atau update bekerja, disk bisa 100% dan seluruh sistem terasa hang.",
            steps=[
                "Prioritas utama: pindahkan Windows ke SSD SATA/NVMe (peningkatan terbesar).",
                "Sementara itu, jalankan Optimize Drives (defrag) untuk HDD ini.",
                "Kurangi program startup dan layanan latar belakang yang berat.",
                "Jangan memakai disk ini untuk game/VM atau pekerjaan berat bersamaan.",
                "Periksa kesehatan HDD secara rutin karena disk tua memperparah gejala hang.",
            ],
            evidence=["%s — %s GB" % (boot, target.get("size_gb")),
                      "Tipe media: %s" % target.get("media"),
                      "Tipe bus: %s" % target.get("bus")],
            actions=["open_dfrgui", "open_startup", "open_taskmgr"],
        )

    # ------------------------------------------------------------- services
    def _rule_services(self):
        scm = {}
        for e in self.events:
            if e.get("id") not in (7000, 7009, 7022, 7031, 7034, 7026):
                continue
            if "service control manager" not in str(e.get("prov") or "").lower():
                continue
            msg = str(e.get("msg") or "")
            name = None
            for pattern in (
                r"waiting for the (.+?) service",
                r"The (.+?) service failed to start",
                r"The (.+?) service hung on starting",
                r"The (.+?) service terminated unexpectedly",
            ):
                match = re.search(pattern, msg)
                if match:
                    name = match.group(1).strip()
                    break
            if e.get("id") == 7026:
                drivers = msg.split("did not load:")[-1].strip()
                name = "driver boot: " + drivers[:80]
            if not name:
                continue
            entry = scm.setdefault(name, {"count": 0, "last": "", "ids": set(), "msg": msg})
            entry["count"] += 1
            entry["ids"].add(e.get("id"))
            if str(e.get("t") or "") > entry["last"]:
                entry["last"] = str(e.get("t") or "")
        evidence = ["%s — %dx (ID %s), terakhir %s" % (
            name, entry["count"], "/".join(str(i) for i in sorted(entry["ids"])), _pretty(entry["last"]))
            for name, entry in sorted(scm.items(), key=lambda kv: -kv[1]["count"])[:6]]
        stuck = _list(self.services.get("pending"))
        auto = [s for s in _list(self.services.get("auto")) if not self._benign_service(s.get("name"))]
        if scm:
            self.add(
                id="service_fail", severity="warning", category="service",
                title="Layanan Windows gagal start atau timeout",
                summary="%d layanan bermasalah dalam 14-30 hari terakhir." % len(scm),
                cause="Layanan tidak merespons dalam 30 detik (timeout), crash, atau driver boot gagal dimuat. "
                      "Setiap timeout menambah waktu boot dan bisa membuat desktop terasa hang.",
                steps=[
                    "Lihat nama layanan pada bukti; tentukan apakah milik Windows atau aplikasi pihak ketiga.",
                    "Untuk layanan pihak ketiga: perbarui/reinstal aplikasinya.",
                    "Jalankan SFC dan DISM untuk memperbaiki file sistem yang rusak.",
                    "Untuk driver boot yang gagal dimuat: perbarui driver chipset/storage dan cek Device Manager.",
                    "Periksa Event Viewer pada waktu kejadian untuk detail tambahan.",
                ],
                evidence=evidence,
                count=sum(v["count"] for v in scm.values()),
                actions=["open_services", "sfc_scan", "open_eventvwr"],
            )
        if stuck:
            self.add(
                id="service_stuck", severity="warning", category="service",
                title="Ada layanan yang macet dalam transisi",
                summary=", ".join(str(s.get("name")) for s in stuck[:5]),
                cause="Layanan berhenti di status Start Pending/Stop Pending — biasanya karena driver "
                      "atau I/O disk yang tidak merespons.",
                steps=["Restart komputer untuk membersihkan status transisi.",
                       "Bila berulang, cek Event Viewer dan driver terkait layanan tersebut."],
                evidence=["%s — %s" % (s.get("display") or s.get("name"), s.get("status")) for s in stuck[:6]],
                count=len(stuck), actions=["open_services"],
            )
        if auto:
            self.add(
                id="service_stopped", severity="warning" if len(auto) >= 3 else "info",
                category="service",
                title="Layanan otomatis tidak berjalan",
                summary="%d layanan seharusnya berjalan otomatis tetapi berhenti." % len(auto),
                cause="Konfigurasi startup layanan gagal, dependensi belum siap, atau layanan dimatikan manual.",
                steps=[
                    "Buka Services, cek layanan tersebut dan coba Start.",
                    "Bila gagal dengan kode error, catat kodenya dan cari driver/aplikasi terkait.",
                    "Untuk layanan yang tidak Anda butuhkan, ubah ke Manual agar tidak memperlambat boot.",
                ],
                evidence=["%s (%s) — %s" % (s.get("display") or s.get("name"), s.get("name"), s.get("state"))
                          for s in auto[:6]],
                count=len(auto), actions=["open_services"],
            )

    @staticmethod
    def _benign_service(name) -> bool:
        low = str(name or "").lower()
        return any(token in low for token in BENIGN_SERVICE)

    # -------------------------------------------------------------- drivers
    def _rule_drivers(self):
        bad = [d for d in _list(self.drivers.get("bad"))
               if str(d.get("problem") or "") != "CM_PROB_DISABLED"]
        if bad:
            evidence = ["%s — %s (%s, %s)" % (d.get("name"), d.get("status"), d.get("cls"), d.get("problem"))
                        for d in bad[:6]]
            important = [d for d in bad if str(d.get("cls") or "").lower() in (
                "display", "scsiadapter", "hdc", "net", "system", "usb", "media")]
            self.add(
                id="driver_bad", severity="warning" if not important else "warning",
                category="driver",
                title="Perangkat dengan driver bermasalah",
                summary="%d perangkat melaporkan error di Device Manager." % len(bad),
                cause="Driver tidak terpasang benar, tidak kompatibel, atau perangkat mengalami gangguan hardware.",
                steps=[
                    "Buka Device Manager; perangkat dengan tanda seru kuning adalah yang bermasalah.",
                    "Klik kanan → Update driver, atau unduh driver resmi dari situs produsen.",
                    "Bila tetap gagal: Uninstall device (centang hapus driver), restart, lalu instal ulang.",
                    "Untuk perangkat USB/audio yang tidak dipakai, nonaktifkan agar tidak memicu error berulang.",
                ],
                evidence=evidence, count=len(bad),
                actions=["open_devicemgr", "open_wu"],
            )
        pnp = [e for e in _list(self.drivers.get("events")) if e.get("id") in (219, 411)]
        if pnp:
            self.add(
                id="driver_load", severity="warning", category="driver",
                title="Driver gagal dimuat saat boot",
                summary="%d kejadian driver gagal dimuat." % len(pnp),
                cause="Driver tidak ditemukan/rusak atau tidak cocok dengan versi Windows.",
                steps=["Perbarui driver chipset dan perangkat terkait.",
                       "Jalankan SFC untuk memulihkan driver bawaan Windows.",
                       "Cek Device Manager untuk perangkat dengan tanda seru."],
                evidence=["%s: %s" % (_pretty(e.get("t")), str(e.get("msg"))[:150]) for e in pnp[:4]],
                count=len(pnp), actions=["open_devicemgr", "sfc_scan"],
            )

    # --------------------------------------------------------------- memory
    def _rule_memory(self):
        used = self.computer.get("ram_used_pct")
        total = self.computer.get("ram_total_gb")
        if not isinstance(used, (int, float)):
            return
        top = sorted(_list(self.startup.get("processes")),
                     key=lambda p: -(p.get("ram_mb") or 0))[:3]
        evidence = ["RAM %s GB, terpakai %.0f%%, bebas %s GB" % (total, used, self.computer.get("ram_free_gb"))]
        evidence += ["%s — %s MB" % (p.get("name"), p.get("ram_mb")) for p in top]
        if used >= 92:
            severity = "critical"
        elif used >= 85:
            severity = "warning"
        elif used >= 75:
            severity = "info"
        else:
            return
        self.add(
            id="memory_pressure", severity=severity, category="memory",
            title="Penggunaan memori tinggi",
            summary="RAM terpakai %.0f%% saat pemindaian." % used,
            cause="Terlalu banyak aplikasi/tab berjalan, kebocoran memori pada aplikasi, "
                  "atau RAM fisik kurang untuk beban kerja.",
            steps=[
                "Tutup aplikasi/tab yang tidak dipakai; urutkan Task Manager berdasarkan Memory.",
                "Cari aplikasi yang memorinya terus naik (memory leak), lalu restart aplikasi tersebut.",
                "Pastikan pagefile aktif dan dikelola otomatis.",
                "Bila beban kerja memang berat, tambah RAM (prioritaskan kapasitas, lalu kecepatan).",
            ],
            evidence=evidence, actions=["open_taskmgr", "pagefile_auto"],
        )

    def _rule_pagefile(self):
        pagefile = _list(self.sys.get("pagefile"))
        auto = self.computer.get("pagefile_auto")
        total_mb = sum(int(p.get("alloc_mb") or 0) for p in pagefile)
        evidence = ["%s — %s MB" % (p.get("name"), p.get("alloc_mb")) for p in pagefile]
        if not pagefile:
            self.add(
                id="pagefile_off", severity="warning", category="memory",
                title="Pagefile tidak aktif",
                summary="Windows tidak memiliki file paging.",
                cause="Pagefile dimatikan manual. Tanpa pagefile, aplikasi bisa gagal saat memori "
                      "fisik penuh dan sistem lebih mudah hang.",
                steps=["Aktifkan kembali: System Properties → Advanced → Performance Settings → "
                       "Advanced → Virtual memory → System managed size.",
                       "Restart komputer setelah perubahan."],
                evidence=evidence or ["Tidak ada Win32_PageFileUsage"], actions=["pagefile_auto"],
            )
        elif auto is False and total_mb < 4096:
            self.add(
                id="pagefile_small", severity="warning", category="memory",
                title="Pagefile dikonfigurasi manual dan terlalu kecil",
                summary="Ukuran total hanya %d MB." % total_mb,
                cause="Pagefile manual yang kecil membatasi memori commit; aplikasi bisa crash/hang "
                      "saat memori hampir penuh.",
                steps=["Atur ke System managed size, atau minimal 1.5x RAM untuk beban berat.",
                       "Restart agar ukuran baru berlaku."],
                evidence=evidence, actions=["pagefile_auto"],
            )

    def _rule_fast_startup(self):
        if self.sys.get("fast_startup") != 1:
            return
        self.add(
            id="fast_startup", severity="warning", category="config",
            title="Fast Startup aktif",
            summary="Windows memakai hibernasi parsial saat shutdown.",
            cause="Fast Startup menyimpan state kernel ke disk. Kombinasi driver lama dan state "
                  "tersimpan ini sering menyebabkan hang saat shutdown/boot dan crash setelah restart.",
            steps=[
                "Matikan Fast Startup dengan tombol perbaikan di kartu ini.",
                "Restart komputer (bukan shutdown) agar state lama benar-benar dibuang.",
                "Bila masalah hilang, biarkan nonaktif; selisih waktu boot biasanya hanya beberapa detik.",
            ],
            evidence=["HiberbootEnabled = 1",
                      "Power plan: " + str(self.sys.get("power_plan") or "-")[:70]],
            actions=["fast_startup_off", "open_power"],
        )

    def _rule_pending_reboot(self):
        pending = [str(x) for x in _list(self.sys.get("pending_reboot")) if x]
        if not pending:
            return
        self.add(
            id="pending_reboot", severity="warning", category="config",
            title="Restart tertunda (update belum selesai)",
            summary=", ".join(pending),
            cause="Windows menunggu restart untuk menyelesaikan pemasangan update/driver.",
            steps=["Simpan pekerjaan lalu restart komputer.",
                   "Setelah restart, periksa Windows Update sampai tidak ada update tertunda."],
            evidence=pending, actions=["open_wu"],
        )

    def _rule_startup_load(self):
        items = _list(self.startup.get("startup"))
        if not items:
            return
        count = len(items)
        evidence = ["%s — %s" % (i.get("name"), str(i.get("cmd"))[:90]) for i in items[:8]]
        if count >= 18:
            self.add(
                id="startup_heavy", severity="warning", category="perf",
                title="Terlalu banyak program startup",
                summary="%d program berjalan otomatis saat login." % count,
                cause="Setiap program startup menambah beban disk/CPU saat login dan memperlambat "
                      "komputer, terutama pada HDD.",
                steps=["Buka Startup Apps dan nonaktifkan yang tidak perlu (OneDrive, updater, browser assistant).",
                       "Di Task Manager, cek kolom Startup impact untuk melihat yang paling berat.",
                       "Sisakan antivirus dan driver penting; nonaktifkan sisanya."],
                evidence=evidence, count=count, actions=["open_startup", "open_taskmgr"],
            )
        elif count >= 10:
            self.add(
                id="startup_mid", severity="info", category="perf",
                title="Program startup cukup banyak",
                summary="%d program berjalan otomatis saat login." % count,
                cause="Beban startup tambahan memperlambat login dan awal penggunaan.",
                steps=["Tinjau Startup Apps; nonaktifkan updater/aplikasi yang jarang dipakai."],
                evidence=evidence, count=count, actions=["open_startup"],
            )
        else:
            self._ok("startup", "perf", "Beban startup ringan",
                     "%d program startup — tidak berlebihan." % count)

        proc_count = self.startup.get("proc_count")
        if isinstance(proc_count, (int, float)) and proc_count > 300:
            self.add(
                id="proc_many", severity="info", category="perf",
                title="Banyak proses berjalan",
                summary="%d proses aktif." % proc_count,
                cause="Banyak proses latar belakang (aplikasi, updater, layanan) membagi CPU/disk.",
                steps=["Tutup aplikasi latar belakang yang tidak perlu dan restart secara berkala."],
                evidence=["Total proses: %s" % proc_count], count=int(proc_count),
                actions=["open_taskmgr"],
            )

    def _rule_gpu_driver(self):
        gpus = _list(self.sys.get("gpu"))
        old = []
        for gpu in gpus:
            date = str(gpu.get("date") or "")
            if len(date) < 10:
                continue
            try:
                year = int(date[:4])
            except ValueError:
                continue
            age_years = datetime.now().year - year
            if age_years >= 2:
                old.append(gpu)
        if not old:
            return
        evidence = ["%s — driver %s (%s)" % (g.get("name"), g.get("driver"), str(g.get("date"))[:10])
                    for g in old[:4]]
        self.add(
            id="gpu_old", severity="warning", category="driver",
            title="Driver grafis sudah berumur",
            summary="%d adaptor grafis memakai driver berusia 2 tahun atau lebih." % len(old),
            cause="Driver GPU lama sering menyebabkan TDR (layar freeze sesaat / BSOD 0x116) "
                  "dan hang saat menonton video atau membuka aplikasi berbasis GPU.",
            steps=["Unduh driver terbaru dari situs NVIDIA/AMD/Intel sesuai model GPU.",
                   "Saat instalasi, pilih opsi clean install (atau gunakan DDU di Safe Mode).",
                   "Setelah update, uji dengan video/browser dan lihat apakah hang hilang.",
                   "Untuk laptop, utamakan driver dari produsen laptop bila ada."],
            evidence=evidence, count=len(old), actions=["open_devicemgr", "open_wu"],
        )

    def _rule_av(self):
        av = [a for a in _list(self.sys.get("antivirus")) if a.get("name")]
        others = [a for a in av if "defender" not in str(a.get("name")).lower()]
        if len(av) >= 3 or len(others) >= 2:
            self.add(
                id="av_conflict", severity="warning", category="security",
                title="Beberapa antivirus aktif bersamaan",
                summary=", ".join(str(a.get("name")) for a in av[:4]),
                cause="Dua antivirus dengan real-time protection saling berebut file dan dapat "
                      "membuat sistem hang saat scan.",
                steps=["Pilih satu antivirus utama dan hapus yang lain (gunakan removal tool resmi).",
                       "Restart, lalu pastikan Windows Security tetap aktif.",
                       "Kecualikan folder kerja berat dari real-time scan bila perlu."],
                evidence=[str(a.get("name")) for a in av[:5]], count=len(av),
                actions=["open_security"],
            )

    # -------------------------------------------------------------- hardware
    def _rule_whea(self):
        whea = _list(self.thermal.get("whea"))
        if not whea:
            return
        self.add(
            id="whea", severity="critical", category="hw",
            title="Error hardware terdeteksi (WHEA)",
            summary="%d kejadian WHEA-Logger dalam 30 hari." % len(whea),
            cause="CPU, RAM, PCIe, atau jalur daya melaporkan error hardware. Ini penyebab langsung "
                  "BSOD 0x124 dan freeze total.",
            steps=[
                "Perbarui BIOS/UEFI dan driver chipset.",
                "Matikan overclock/XMP, lalu uji stabilitas.",
                "Uji RAM satu per satu dengan Windows Memory Diagnostic atau MemTest86.",
                "Cek suhu CPU/VRM dan pastikan pendingin terpasang benar.",
                "Bila tetap muncul, periksa servis hardware (mainboard/CPU).",
            ],
            evidence=["%s — ID %s %s" % (_pretty(e.get("t")), e.get("id"), str(e.get("msg"))[:120])
                      for e in whea[:5]],
            count=len(whea), actions=["open_mdsched", "open_devicemgr"],
        )

    def _rule_thermal(self):
        temps = [t.get("celsius") for t in _list(self.thermal.get("temps"))
                 if isinstance(t.get("celsius"), (int, float))]
        throttle = _list(self.thermal.get("throttle"))
        hot = [t for t in temps if t >= 85]
        warm = [t for t in temps if 75 <= t < 85]
        evidence = ["Suhu zona: %s°C" % ", ".join("%.0f" % t for t in temps[:4])] if temps else []
        evidence += ["Throttling CPU: %s" % _pretty(e.get("t")) for e in throttle[:4]]
        if hot:
            self.add(
                id="thermal_hot", severity="critical", category="hw",
                title="Suhu sistem terlalu tinggi",
                summary="Sensor melaporkan hingga %.0f°C." % max(hot),
                cause="Pendingin kotor, thermal paste kering, atau ventilasi tertutup.",
                steps=["Matikan komputer; bersihkan debu pada kipas dan heatsink.",
                       "Ganti thermal paste CPU/GPU bila sudah lebih dari 3 tahun.",
                       "Pastikan ventilasi tidak tertutup dan Kipas berputar normal.",
                       "Batasi beban berat sampai suhu normal kembali."],
                evidence=evidence, count=len(hot), actions=["open_taskmgr"],
            )
        elif warm or throttle:
            self.add(
                id="thermal_warm", severity="warning", category="hw",
                title="Suhu tinggi / CPU throttling",
                summary="Sistem menurunkan performa untuk mendinginkan diri.",
                cause="Suhu mendekati batas membuat CPU menurunkan clock, sehingga sistem terasa lambat/hang.",
                steps=["Bersihkan debu dan pastikan aliran udara baik.",
                       "Ganti thermal paste bila suhu tetap tinggi.",
                       "Hindari menaruh laptop di permukaan lunak yang menutup ventilasi.",
                       "Periksa proses yang membebani CPU terus-menerus di Task Manager."],
                evidence=evidence or ["Event throttling terdeteksi"], count=len(throttle) or len(warm),
                actions=["open_taskmgr"],
            )
        cur = self.thermal.get("cur_mhz")
        mx = self.thermal.get("max_mhz")
        load = self.thermal.get("load")
        if isinstance(cur, (int, float)) and isinstance(mx, (int, float)) and mx and \
                cur < mx * 0.6 and isinstance(load, (int, float)) and load >= 20:
            self.add(
                id="cpu_throttle", severity="warning", category="hw",
                title="CPU berjalan jauh di bawah clock maksimum",
                summary="Clock saat ini %s MHz dari maksimum %s MHz pada beban %s%%." % (cur, mx, load),
                cause="Power limit, thermal throttling, atau pengaturan daya yang membatasi CPU.",
                steps=["Ganti power plan ke Balanced/High performance.",
                       "Cek suhu; bila tinggi, bersihkan pendingin.",
                       "Perbarui BIOS dan driver chipset agar manajemen daya benar."],
                evidence=["CurrentClockSpeed=%s, MaxClockSpeed=%s, Load=%s%%" % (cur, mx, load)],
                actions=["power_balanced", "open_power"],
            )

    def _rule_uptime(self):
        hours = self.os.get("uptime_hours")
        if not isinstance(hours, (int, float)) or hours < 168:
            return
        days = int(hours // 24)
        self.add(
            id="uptime", severity="info", category="config",
            title="Komputer belum di-restart cukup lama",
            summary="Uptime %d hari." % days,
            cause="Memori dan handle yang tidak dilepas aplikasi menumpuk seiring waktu.",
            steps=["Restart komputer minimal seminggu sekali.",
                   "Aktifkan kembali Fast Startup? Tidak — biarkan mati bila ada masalah hang."],
            evidence=["Uptime %s jam" % hours], count=days, actions=["open_taskmgr"],
        )

    def _rule_secure_boot(self):
        if self.sys.get("secure_boot") is False:
            self.add(
                id="secure_boot", severity="info", category="security",
                title="Secure Boot tidak aktif",
                summary="Firmware tidak berada dalam mode Secure Boot.",
                cause="Secure Boot nonaktif (mungkin karena instalasi lama atau pengaturan BIOS).",
                steps=["Aktifkan Secure Boot di BIOS/UEFI bila Windows mendukung.",
                       "Pastikan mode boot UEFI (bukan Legacy/CSM)."],
                evidence=["Confirm-SecureBootUEFI = False"], actions=[],
            )

    # ---------------------------------------------------------------- misc
    def _rule_noise(self):
        groups = {}
        for e in self.events:
            if e.get("lvl") not in (1, 2):
                continue
            prov = str(e.get("prov") or "")
            low = prov.lower()
            if any(token in low for token in NOISE_IGNORE_PROV):
                continue
            if e.get("id") in NOISE_IGNORE_IDS:
                continue
            key = (prov, e.get("id"))
            entry = groups.setdefault(key, {"count": 0, "last": "", "msg": ""})
            entry["count"] += 1
            if str(e.get("t") or "") > entry["last"]:
                entry["last"] = str(e.get("t") or "")
                entry["msg"] = str(e.get("msg") or "")[:120]
        frequent = [(k, v) for k, v in groups.items() if v["count"] >= 3]
        if not frequent:
            return
        frequent.sort(key=lambda kv: -kv[1]["count"])
        evidence = ["%s (ID %s) — %dx, terakhir %s: %s" % (
            prov, eid, v["count"], _pretty(v["last"]), v["msg"])
            for (prov, eid), v in frequent[:6]]
        self.add(
            id="noise", severity="info", category="stability",
            title="Error lain yang berulang",
            summary="%d jenis error lain muncul minimal 3 kali." % len(frequent),
            cause="Beragam; bisa komponen opsional, driver, atau aplikasi tertentu. "
                  "Perhatikan yang paling sering muncul.",
            steps=["Buka Event Viewer dan filter berdasarkan sumber/ID tersebut.",
                   "Cari ID + nama provider di mesin pencari untuk penjelasan resmi.",
                   "Bila error terkait perangkat yang tidak dipakai, nonaktifkan perangkatnya."],
            evidence=evidence, count=sum(v["count"] for k, v in frequent),
            actions=["open_eventvwr"],
        )

    def _rule_failed_checks(self):
        for key, value in self.data.items():
            if not isinstance(value, dict) or "__error__" not in value:
                continue
            label = {
                "system": "sistem & konfigurasi", "events": "log peristiwa",
                "disk": "disk & SMART", "drivers": "driver", "services": "layanan",
                "startup": "startup & proses", "thermal": "suhu & hardware",
            }.get(key, key)
            self.add(
                id="check_failed_" + key, severity="info", category="config",
                title="Pemeriksaan %s tidak lengkap" % label,
                summary=str(value.get("__error__"))[:200],
                cause="Sebagian data butuh hak administrator atau tidak tersedia di perangkat ini.",
                steps=["Jalankan PC Doctor sebagai administrator untuk hasil yang lebih lengkap."],
                evidence=[str(value.get("__error__"))[:300]],
            )

    def _rule_deep_scan(self):
        deep = self.data.get("deep")
        if not isinstance(deep, dict):
            return
        if "__error__" in deep:
            self.add(
                id="deep_failed", severity="info", category="config",
                title="Verifikasi integritas file tidak dijalankan",
                summary=str(deep.get("__error__"))[:200],
                cause="SFC membutuhkan hak administrator dan waktu beberapa menit.",
                steps=["Jalankan PC Doctor sebagai administrator, lalu ulangi pemindaian mendalam."],
                evidence=[str(deep.get("__error__"))[:300]],
            )
            return
        verdict = deep.get("verdict")
        tail = [str(line)[:160] for line in (deep.get("output") or [])[-6:]]
        if verdict == "clean":
            self._ok("sfc_clean", "stability", "File sistem Windows utuh",
                     "SFC tidak menemukan pelanggaran integritas.")
        elif verdict == "corrupt":
            self.add(
                id="sfc_corrupt", severity="warning", category="stability",
                title="SFC menemukan file sistem Windows rusak",
                summary="Ada file komponen Windows yang tidak konsisten atau telah diperbaiki.",
                cause="Kerusakan komponen Windows, sering akibat crash mendadak, update gagal, atau disk bermasalah.",
                steps=["Jalankan perbaikan SFC (sfc /scannow) dari tombol di bawah.",
                       "Bila SFC tidak bisa memperbaiki, jalankan DISM RestoreHealth.",
                       "Restart lalu ulangi verifikasi; bila tetap rusak, lakukan Repair Upgrade Windows."],
                evidence=tail, actions=["sfc_scan", "dism_restore"],
            )
        else:
            self.add(
                id="sfc_unknown", severity="info", category="stability",
                title="Verifikasi SFC tidak memberikan hasil pasti",
                summary="Output SFC tidak dapat disimpulkan otomatis.",
                cause="SFC mungkin terhenti atau output tidak lengkap.",
                steps=["Jalankan ulang sfc /scannow di jendela administrator."],
                evidence=tail, actions=["sfc_scan"],
            )

    def _rule_ok_state(self):
        if not self.ev("WER-SystemErrorReporting", 1001) and not self.ev("Kernel-Power", 41):
            self._ok("no_crash", "stability", "Tidak ada crash kernel",
                     "Tidak ditemukan BSOD atau restart paksa dalam 30 hari terakhir.")
        if not self.hangs:
            self._ok("no_hang", "hang", "Tidak ada aplikasi hang",
                     "Tidak ada event Application Hang dalam 45 hari terakhir.")
        if not _list(self.disk.get("events")) and _list(self.disk.get("disks")):
            self._ok("disk_ok", "disk", "Status disk sehat",
                     "Tidak ada error I/O atau SMART yang mengkhawatirkan.")
        bad = [d for d in _list(self.drivers.get("bad"))
               if str(d.get("problem") or "") != "CM_PROB_DISABLED"]
        if not bad:
            self._ok("driver_ok", "driver", "Semua perangkat dikenali",
                     "Device Manager tidak melaporkan perangkat bermasalah.")


def build_summary(data: dict) -> list:
    system = data.get("system") or {}
    if "__error__" in system:
        return []
    os_info = system.get("os") or {}
    computer = system.get("computer") or {}
    cpu = system.get("cpu") or {}
    disk = data.get("disk") or {}
    volumes = system.get("volumes") or []
    boot = next((v for v in volumes if str(v.get("letter", "")).startswith("C")), None)
    rows = [
        ("Sistem operasi", os_info.get("caption") or "-"),
        ("Build", os_info.get("build") or "-"),
        ("Prosesor", str(cpu.get("name") or "-").split(" CPU")[0]),
        ("RAM", "%s GB (%s%% terpakai)" % (computer.get("ram_total_gb"), computer.get("ram_used_pct"))),
        ("Uptime", "%s jam" % os_info.get("uptime_hours")),
        ("Disk sistem", disk.get("boot_disk") or "-"),
        ("Ruang C:", "%s GB bebas dari %s GB" % (boot.get("free_gb"), boot.get("total_gb")) if boot else "-"),
    ]
    return [{"label": label, "value": str(value)} for label, value in rows]


def analyze(data: dict, admin: bool = False) -> Analysis:
    return Analyzer(data, admin=admin).run()
