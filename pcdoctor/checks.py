"""Kolektor data diagnostik Windows (lewat PowerShell + WMI/CIM).

Setiap pemeriksaan berdiri sendiri: bila satu gagal (mis. butuh hak admin),
pemeriksaan lain tetap berjalan dan hasilnya dilaporkan sebagai peringatan.
"""

from __future__ import annotations

from . import ps

# --------------------------------------------------------------------------
# 1. Sistem, memori, konfigurasi
# --------------------------------------------------------------------------
_SCRIPT_SYSTEM = r"""
$os  = Get-CimInstance Win32_OperatingSystem
$cs  = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1

$gpu = @()
foreach ($g in @(Get-CimInstance Win32_VideoController)) {
    $gpu += [pscustomobject]@{
        name   = [string]$g.Name
        driver = [string]$g.DriverVersion
        date   = (SafeDate $g.DriverDate)
        vram_mb= [math]::Round(([double]$g.AdapterRAM) / 1MB)
        status = [string]$g.Status
    }
}

$mem = @()
foreach ($m in @(Get-CimInstance Win32_PhysicalMemory)) {
    $mem += [pscustomobject]@{
        cap_gb = [math]::Round(([double]$m.Capacity) / 1GB)
        speed  = $m.Speed
        maker  = [string]$m.Manufacturer
        slot   = [string]$m.DeviceLocator
    }
}
$arr = Get-CimInstance Win32_PhysicalMemoryArray | Select-Object -First 1

$pf = @()
foreach ($p in @(Get-CimInstance Win32_PageFileUsage)) {
    $pf += [pscustomobject]@{
        name = [string]$p.Name
        alloc_mb = $p.AllocatedBaseSize
        used_mb  = $p.CurrentUsage
        peak_mb  = $p.PeakUsage
    }
}

$vols = @()
foreach ($v in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
    $vols += [pscustomobject]@{
        letter = [string]$v.DeviceID
        label  = [string]$v.VolumeName
        fs     = [string]$v.FileSystem
        total_gb = [math]::Round(([double]$v.Size) / 1GB, 1)
        free_gb  = [math]::Round(([double]$v.FreeSpace) / 1GB, 1)
    }
}

$fast = $null
$pp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled
if ($null -ne $pp) { $fast = [int]$pp.HiberbootEnabled }

$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'Komponen Windows (CBS)' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
if ($null -ne (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations)) { $pending += 'PendingFileRenameOperations' }

$av = @()
foreach ($a in @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct)) {
    $av += [pscustomobject]@{ name = [string]$a.displayName; state = $a.productState }
}

$smb = @()
foreach ($s in @(Get-SmbMapping)) {
    $smb += [pscustomobject]@{ local = [string]$s.LocalPath; remote = [string]$s.RemotePath; status = [string]$s.Status }
}

$power = ''
try { $power = (([string](powercfg /getactivescheme)) -replace '\s+', ' ').Trim() } catch {}

$sysmain = 'unknown'
$s1 = Get-Service SysMain
if ($s1) { $sysmain = [string]$s1.Status + '/' + [string]$s1.StartType }
$wsearch = 'unknown'
$s2 = Get-Service WSearch
if ($s2) { $wsearch = [string]$s2.Status + '/' + [string]$s2.StartType }

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch {}

$lastUpdate = $null
try {
    $hf = Get-CimInstance Win32_QuickFixEngineering | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($hf) { $lastUpdate = ([string]$hf.HotFixID) + ' / ' + (SafeDate $hf.InstalledOn) }
} catch {}

$battery = $null
$b = Get-CimInstance Win32_Battery | Select-Object -First 1
if ($b) {
    $design = $null; $full = $null
    try { $design = $b.DesignCapacity } catch {}
    try { $full = $b.FullChargeCapacity } catch {}
    $battery = [pscustomobject]@{
        charge = $b.EstimatedChargeRemaining
        status = $b.BatteryStatus
        design = $design
        full   = $full
    }
}

$uptime = 0
try { $uptime = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1) } catch {}

$ramTotal = [double]$cs.TotalPhysicalMemory
$ramFree  = [double]$os.FreePhysicalMemory * 1KB
$ramPct   = 0
if ($ramTotal -gt 0) { $ramPct = [math]::Round((1 - ($ramFree / $ramTotal)) * 100, 1) }

Emit @{
    os = [pscustomobject]@{
        caption = [string]$os.Caption; version = [string]$os.Version; build = [string]$os.BuildNumber
        arch = [string]$os.OSArchitecture; install = (SafeDate $os.InstallDate)
        lastboot = (SafeDate $os.LastBootUpTime); uptime_hours = $uptime
    }
    computer = [pscustomobject]@{
        vendor = [string]$cs.Manufacturer; model = [string]$cs.Model
        ram_total_gb = [math]::Round($ramTotal / 1GB, 1)
        ram_free_gb  = [math]::Round($ramFree / 1GB, 1)
        ram_used_pct = $ramPct
        pagefile_auto = $cs.AutomaticManagedPagefile
    }
    cpu = [pscustomobject]@{
        name = [string]$cpu.Name; cores = $cpu.NumberOfCores
        threads = $cpu.NumberOfLogicalProcessors
        max_mhz = $cpu.MaxClockSpeed; cur_mhz = $cpu.CurrentClockSpeed
        load = $cpu.LoadPercentage
    }
    gpu = @($gpu); memory = @($mem); slots = $arr.MemoryDevices
    pagefile = @($pf); volumes = @($vols)
    fast_startup = $fast; pending_reboot = @($pending)
    antivirus = @($av); smb = @($smb)
    power_plan = [string]$power; battery = $battery
    sysmain = [string]$sysmain; wsearch = [string]$wsearch
    secure_boot = $secureBoot; last_update = $lastUpdate
}
"""

# --------------------------------------------------------------------------
# 2. Penyimpanan & SMART
# --------------------------------------------------------------------------
_SCRIPT_DISK = r"""
$disks = @()
foreach ($d in @(Get-PhysicalDisk)) {
    $temp = $null; $wear = $null; $re = $null; $we = $null; $hrs = $null
    try {
        $c = $d | Get-StorageReliabilityCounter
        $temp = $c.Temperature; $wear = $c.Wear
        $re = $c.ReadErrorsTotal; $we = $c.WriteErrorsTotal; $hrs = $c.PowerOnHours
    } catch {}
    $disks += [pscustomobject]@{
        name = [string]$d.FriendlyName
        media = [string]$d.MediaType
        bus = [string]$d.BusType
        size_gb = [math]::Round(([double]$d.Size) / 1GB, 1)
        health = [string]$d.HealthStatus
        op = [string]$d.OperationalStatus
        firmware = [string]$d.FirmwareVersion
        temp = $temp; wear = $wear; read_err = $re; write_err = $we; hours = $hrs
    }
}

$smart = @()
try {
    foreach ($s in @(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus)) {
        $smart += [pscustomobject]@{ name = [string]$s.InstanceName; predict = [bool]$s.PredictFailure; reason = $s.Reason }
    }
} catch {}

$vols = @()
foreach ($v in @(Get-Volume)) {
    if (-not $v.DriveLetter) { continue }
    $vols += [pscustomobject]@{
        letter  = [string]$v.DriveLetter
        label   = [string]$v.FileSystemLabel
        fs      = [string]$v.FileSystem
        health  = [string]$v.HealthStatus
        size_gb = [math]::Round(([double]$v.Size) / 1GB, 1)
        free_gb = [math]::Round(([double]$v.SizeRemaining) / 1GB, 1)
    }
}

$dirty = ''
try { $dirty = ((([string](fsutil dirty query C:)) -replace '\s+', ' ').Trim()) } catch {}
if (-not $dirty) { $dirty = 'tidak diketahui (butuh hak admin)' }

$bootDisk = $null
try {
    $part = Get-Partition -DriveLetter $env:SystemDrive.TrimEnd(':')
    $bootDisk = (Get-Disk -Number $part.DiskNumber).FriendlyName
} catch {}

$diskEvents = @()
try {
    $q = Get-WinEvent -FilterHashtable @{
        LogName = 'System'
        ProviderName = @('disk','Ntfs','volmgr','stornvme','storahci','Microsoft-Windows-Ntfs','Microsoft-Windows-StorPort')
        StartTime = (Get-Date).AddDays(-30)
    } -MaxEvents 120
    foreach ($e in @($q)) {
        $msg = ''
        try { $msg = ([string]$e.Message) -replace "`r`n", ' ' } catch {}
        if ($msg.Length -gt 500) { $msg = $msg.Substring(0, 500) }
        $diskEvents += [pscustomobject]@{
            t = (SafeDate $e.TimeCreated); id = $e.Id; prov = [string]$e.ProviderName
            lvl = $e.Level; msg = $msg
        }
    }
} catch {}

$predict = @()
try {
    foreach ($p in @(Get-CimInstance Win32_DiskDrive | Where-Object { $_.Status -ne 'OK' })) {
        $predict += [pscustomobject]@{ model = [string]$p.Model; status = [string]$p.Status; size_gb = [math]::Round(([double]$p.Size)/1GB,1) }
    }
} catch {}

Emit @{
    disks = @($disks); smart = @($smart); volumes = @($vols)
    dirty = [string]$dirty; boot_disk = [string]$bootDisk
    events = @($diskEvents); bad_drives = @($predict)
}
"""

# --------------------------------------------------------------------------
# 3. Event log (error, crash, hang)
# --------------------------------------------------------------------------
_SCRIPT_EVENTS = r"""
$rows = @()
$q1 = @()
try { $q1 = @(Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=(Get-Date).AddDays(-14)} -MaxEvents 300) } catch {}
$q2 = @()
try { $q2 = @(Get-WinEvent -FilterHashtable @{LogName='Application'; Level=1,2; StartTime=(Get-Date).AddDays(-14)} -MaxEvents 300) } catch {}
$q3 = @()
try {
    $q3 = @(Get-WinEvent -FilterHashtable @{
        LogName = 'System'
        ProviderName = @('Microsoft-Windows-Kernel-Power','Microsoft-Windows-Kernel-Processor-Power','Microsoft-Windows-WHEA-Logger','disk','Ntfs','storahci','stornvme','volmgr','Display','Service Control Manager','Microsoft-Windows-DistributedCOM','Microsoft-Windows-Resource-Exhaustion-Detector')
        StartTime = (Get-Date).AddDays(-30)
    } -MaxEvents 250)
} catch {}

foreach ($e in @($q1) + @($q2) + @($q3)) {
    if ($null -eq $e) { continue }
    $msg = ''
    try { $msg = ([string]$e.Message) -replace "`r`n", ' ' -replace "`n", ' ' } catch {}
    if ($msg.Length -gt 600) { $msg = $msg.Substring(0, 600) }
    $rows += [pscustomobject]@{
        log = [string]$e.LogName; t = (SafeDate $e.TimeCreated); id = $e.Id
        prov = [string]$e.ProviderName; lvl = $e.Level; msg = $msg
    }
}

$hangs = @()
try {
    $h = Get-WinEvent -FilterHashtable @{LogName='Application'; ID=1002; StartTime=(Get-Date).AddDays(-45)} -MaxEvents 60
    foreach ($e in @($h)) {
        $msg = ([string]$e.Message) -replace "`r`n", ' '
        if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
        $hangs += [pscustomobject]@{ t = (SafeDate $e.TimeCreated); msg = $msg }
    }
} catch {}

$crashes = @()
try {
    $h = Get-WinEvent -FilterHashtable @{LogName='Application'; ID=1000; StartTime=(Get-Date).AddDays(-45)} -MaxEvents 60
    foreach ($e in @($h)) {
        $msg = ([string]$e.Message) -replace "`r`n", ' '
        if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
        $crashes += [pscustomobject]@{ t = (SafeDate $e.TimeCreated); msg = $msg }
    }
} catch {}

$rel = @()
try {
    $r = Get-CimInstance Win32_ReliabilityRecords | Where-Object { $_.TimeGenerated -gt (Get-Date).AddDays(-30) } | Select-Object -First 50
    foreach ($x in @($r)) {
        $rel += [pscustomobject]@{
            t = (SafeDate $x.TimeGenerated); source = [string]$x.SourceName
            id = $x.EventIdentifier; product = [string]$x.ProductName
        }
    }
} catch {}

Emit @{ events = @($rows); hangs = @($hangs); crashes = @($crashes); reliability = @($rel) }
"""

# --------------------------------------------------------------------------
# 4. Driver & perangkat
# --------------------------------------------------------------------------
_SCRIPT_DRIVERS = r"""
$bad = @()
foreach ($d in @(Get-PnpDevice -PresentOnly)) {
    if ([string]$d.Status -eq 'OK') { continue }
    $bad += [pscustomobject]@{
        cls = [string]$d.Class; name = [string]$d.FriendlyName
        status = [string]$d.Status; problem = [string]$d.Problem
        instance = [string]$d.InstanceId
    }
}

$total = 0
try { $total = @(Get-PnpDevice -PresentOnly).Count } catch {}

$errEvents = @()
try {
    $q = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName=@('Microsoft-Windows-Kernel-PnP','Microsoft-Windows-User-PnP','PlugPlayManager'); StartTime=(Get-Date).AddDays(-30)} -MaxEvents 60
    foreach ($e in @($q)) {
        $msg = ([string]$e.Message) -replace "`r`n", ' '
        if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
        $errEvents += [pscustomobject]@{ t=(SafeDate $e.TimeCreated); id=$e.Id; prov=[string]$e.ProviderName; msg=$msg }
    }
} catch {}

$power = @()
try {
    foreach ($p in @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match 'Battery|AC Adapter|Power' -and $_.ConfigManagerErrorCode -ne 0 })) {
        $power += [pscustomobject]@{ name = [string]$p.Name; code = $p.ConfigManagerErrorCode }
    }
} catch {}

Emit @{ bad = @($bad); total = $total; events = @($errEvents); power = @($power) }
"""

# --------------------------------------------------------------------------
# 5. Layanan Windows
# --------------------------------------------------------------------------
_SCRIPT_SERVICES = r"""
$auto = @()
foreach ($s in @(Get-CimInstance Win32_Service)) {
    if ($s.StartMode -ne 'Auto') { continue }
    if ($s.State -eq 'Running') { continue }
    $auto += [pscustomobject]@{
        name = [string]$s.Name; display = [string]$s.DisplayName
        state = [string]$s.State; exit = $s.ExitCode
    }
}

$pending = @()
foreach ($s in @(Get-Service)) {
    if ($s.Status -eq 'StartPending' -or $s.Status -eq 'StopPending' -or $s.Status -eq 'PausePending') {
        $pending += [pscustomobject]@{ name = [string]$s.Name; display = [string]$s.DisplayName; status = [string]$s.Status }
    }
}

$total = 0; $running = 0
try { $all = @(Get-Service); $total = $all.Count; $running = @($all | Where-Object { $_.Status -eq 'Running' }).Count } catch {}

$third = @()
try {
    $q = Get-CimInstance Win32_Service | Where-Object { $_.State -eq 'Running' -and $_.PathName -and $_.PathName -notmatch '\\Windows\\' } | Select-Object -First 40
    foreach ($s in @($q)) { $third += [pscustomobject]@{ name=[string]$s.Name; display=[string]$s.DisplayName } }
} catch {}

Emit @{ auto = @($auto); pending = @($pending); total = $total; running = $running; third_party = @($third) }
"""

# --------------------------------------------------------------------------
# 6. Startup, proses, beban sistem
# --------------------------------------------------------------------------
_SCRIPT_STARTUP = r"""
$startup = @()
try {
    foreach ($s in @(Get-CimInstance Win32_StartupCommand)) {
        $startup += [pscustomobject]@{ name=[string]$s.Name; cmd=[string]$s.Command; loc=[string]$s.Location; user=[string]$s.User }
    }
} catch {}

$procs = @()
foreach ($p in @(Get-Process | Sort-Object WS -Descending | Select-Object -First 15)) {
    $resp = $true
    try { $resp = [bool]$p.Responding } catch { $resp = $true }
    $cpu = 0
    try { $cpu = [math]::Round([double]$p.CPU, 1) } catch {}
    $procs += [pscustomobject]@{ name = [string]$p.ProcessName; id = $p.Id; ram_mb = [math]::Round(([double]$p.WS)/1MB); cpu_s = $cpu; responding = $resp }
}

$notResp = @()
foreach ($p in @(Get-Process)) {
    $r = $null
    try { $r = $p.Responding } catch { $r = $null }
    if ($r -eq $false) {
        $notResp += [pscustomobject]@{ name = [string]$p.ProcessName; id = $p.Id; ram_mb = [math]::Round(([double]$p.WS)/1MB); title = [string]$p.MainWindowTitle }
    }
}

$procCount = 0; $threadCount = 0
try { $all = @(Get-Process); $procCount = $all.Count; $threadCount = @($all | Measure-Object -Property Threads -Sum).Sum } catch {}

Emit @{ startup = @($startup); processes = @($procs); not_responding = @($notResp); proc_count = $procCount; thread_count = $threadCount }
"""

# --------------------------------------------------------------------------
# 7. Suhu, daya, hardware error
# --------------------------------------------------------------------------
_SCRIPT_THERMAL = r"""
$whea = @()
try {
    $q = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=(Get-Date).AddDays(-30)} -MaxEvents 40
    foreach ($e in @($q)) {
        $msg = ([string]$e.Message) -replace "`r`n", ' '
        if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
        $whea += [pscustomobject]@{ t=(SafeDate $e.TimeCreated); id=$e.Id; lvl=$e.Level; msg=$msg }
    }
} catch {}

$throttle = @()
try {
    $q = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Processor-Power'; ID=37; StartTime=(Get-Date).AddDays(-45)} -MaxEvents 40
    foreach ($e in @($q)) { $throttle += [pscustomobject]@{ t = (SafeDate $e.TimeCreated); msg = (([string]$e.Message) -replace "`r`n", ' ') } }
} catch {}

$temps = @()
try {
    foreach ($z in @(Get-CimInstance -Namespace root\wmi -ClassName MSAcpi_ThermalZoneTemperature)) {
        $temps += [pscustomobject]@{ zone = [string]$z.InstanceName; celsius = [math]::Round((([double]$z.CurrentTemperature)/10) - 273.15, 1) }
    }
} catch {}

$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$fans = @()
try {
    foreach ($f in @(Get-CimInstance Win32_Fan | Select-Object -First 3)) {
        $fans += [pscustomobject]@{ name = [string]$f.Name; status = [string]$f.Status; active = $f.Active }
    }
} catch {}

Emit @{
    whea = @($whea); throttle = @($throttle); temps = @($temps)
    cur_mhz = $cpu.CurrentClockSpeed; max_mhz = $cpu.MaxClockSpeed; load = $cpu.LoadPercentage
    fans = @($fans)
}
"""


# --------------------------------------------------------------------------


def _run(script: str, timeout: int) -> dict:
    return ps.run_powershell(script, timeout=timeout)


def check_system() -> dict:
    return _run(_SCRIPT_SYSTEM, 120)


def check_disk() -> dict:
    return _run(_SCRIPT_DISK, 150)


def check_events() -> dict:
    return _run(_SCRIPT_EVENTS, 180)


def check_drivers() -> dict:
    return _run(_SCRIPT_DRIVERS, 150)


def check_services() -> dict:
    return _run(_SCRIPT_SERVICES, 120)


def check_startup() -> dict:
    return _run(_SCRIPT_STARTUP, 120)


def check_thermal() -> dict:
    return _run(_SCRIPT_THERMAL, 120)


CHECKS = [
    {
        "key": "system",
        "label": "Sistem, memori & konfigurasi",
        "hint": "RAM, pagefile, ruang disk, Fast Startup",
        "fn": check_system,
        "weight": 1.0,
    },
    {
        "key": "events",
        "label": "Log peristiwa (error, crash, hang)",
        "hint": "Membaca 14-45 hari riwayat System & Application",
        "fn": check_events,
        "weight": 2.0,
    },
    {
        "key": "disk",
        "label": "Kesehatan disk & SMART",
        "hint": "Status fisik, error baca/tulis, suhu, filesystem",
        "fn": check_disk,
        "weight": 1.4,
    },
    {
        "key": "drivers",
        "label": "Driver & perangkat",
        "hint": "Perangkat bermasalah / kode error",
        "fn": check_drivers,
        "weight": 1.0,
    },
    {
        "key": "services",
        "label": "Layanan Windows",
        "hint": "Layanan otomatis yang gagal atau macet",
        "fn": check_services,
        "weight": 1.0,
    },
    {
        "key": "startup",
        "label": "Startup & beban proses",
        "hint": "Program autostart, proses tidak merespon",
        "fn": check_startup,
        "weight": 1.0,
    },
    {
        "key": "thermal",
        "label": "Suhu, daya & error hardware",
        "hint": "WHEA, throttling CPU, sensor suhu",
        "fn": check_thermal,
        "weight": 1.0,
    },
]
