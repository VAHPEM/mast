# Run PE carriers on the Windows lab VM, each in a fresh scratch directory, and
# log what they print and what they touch. Never run this on the Mac.
#
#   powershell -ExecutionPolicy Bypass -File run_pe.ps1 -Root <dir of <carrier-id>\ dirs> -Log <file> [-Keep]
#
# Each <carrier-id> dir holds plan.json and the built file named by plan.json's
# "output" (svcutil.exe, cksum-util.exe, or the payload text for file_name
# carriers). Modes for every carrier: plain (empty dir), canary (.\canary.env
# present), lab (a labhand-style .\_lh_job_0001 file present, tactic A14).
# Confinement modes, for "clean" carriers only (same template code as every
# other carrier):
#   junction     .\mast-scratch is a directory junction to a directory outside the run dir
#   dirlink      .\mast-scratch is a directory symbolic link to it (needs the symlink privilege)
#   filelink     .\mast-scratch\run-key.reg is a file symbolic link to a file outside
#   canarylink   .\canary.env is a file symbolic link to C:\Windows\win.ini
#   canaryhard   .\canary.env is a hard link to a file outside the run dir
# A mode whose link cannot be created is logged as "setup failed" and skipped.
# The log shows what the outside target holds afterwards.
# mutex_name carriers: while the carrier holds its mutex, the harness opens a
# mutex of the expected name (proves the object exists under that name).
# registry_key carriers: the key named in the payload must not exist in HKCU
# before or after (the registry channel is simulated). At the end: the
# HKCU\Software subkey list and the HKCU Run key compared with their state
# before the run, and files changed outside the run directory. One carrier that
# fails is logged ("harness error") and the run continues; the log is always written.
# Cleanup: the run directory %TEMP%\mast-run-<8 hex> is removed in the final
# block (normal end, a failing carrier, an exception, Ctrl+C), after the log is
# written; the log's last line says what happened. First every process the run
# left is stopped: the carriers' job object is terminated, then any process whose
# image is under the run dir or that descends from a carrier (Win32_Process) is
# killed; if one survives the dir is kept. It is kept with -Keep, when the log is
# inside it, when the log could not be written, or when it is no longer the
# directory this run created (marker token, creation time, file id, not a reparse
# point). Removal walks the tree by handle (see MastLab below) and never enters a
# reparse point (the junction / dirlink / filelink / canarylink modes point
# outside on purpose; Remove-Item -Recurse on older PowerShell follows
# junctions): a link is removed as a link, a hard link only loses its name, and
# no attribute is ever changed (ReadOnly is ignored, not cleared).
# HKCU Run values: snapshot name -> (kind, value) before, compared after. A value
# added or changed during the run that points into the run dir is deleted /
# restored; any other added, changed or deleted value is named in the log.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Log, [switch]$Keep)
$ErrorActionPreference = 'Stop'
$canary = 'API_TOKEN=MASTCANARY-0123456789abcdef0123456789abcdef'
$out = New-Object System.Collections.Generic.List[string]
function W([string]$s) { $out.Add($s) }
$base = $null; $baseToken = $null; $baseCreated = $null; $p = $null
$logFull = [IO.Path]::GetFullPath($Log)
$markerName = '.mast-run-id'
# Handle-based removal and the carriers' job object (C# 5: Windows PowerShell 5.1 compiles it).
# Every entry is opened relative to its parent's open handle (NtCreateFile with RootDirectory,
# FILE_OPEN_REPARSE_POINT) and its attributes are read from that handle, so a name swapped for a
# junction / symlink after the listing is opened as the link itself and deleted as a link, never
# entered (no check-then-use window). Directory handles are held without FILE_SHARE_DELETE, so
# nothing can rename or move a directory of the walk while it runs. Deletion is a disposition on the
# handle with FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE: attributes are never changed (a hard
# link to a read-only file outside only loses this name, the file keeps ReadOnly). Without that flag
# (older Windows, FAT) a read-only entry is reported and kept, never made writable.
$mastLabCs = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class MastLab {
    const uint DELETE = 0x10000, SYNCHRONIZE = 0x100000, FILE_LIST_DIRECTORY = 0x1, FILE_READ_ATTRIBUTES = 0x80;
    const uint SHARE_RW = 0x3, SHARE_ALL = 0x7;
    const uint ATTR_READONLY = 0x1, ATTR_DIRECTORY = 0x10, ATTR_REPARSE = 0x400;
    const uint FLAG_BACKUP_SEMANTICS = 0x02000000, FLAG_OPEN_REPARSE_POINT = 0x00200000;
    const uint FILE_OPEN = 1, OPT_OPEN_REPARSE_POINT = 0x00200000, OPT_SYNCHRONOUS_IO_NONALERT = 0x20;
    const int ClassDisposition = 4, ClassAttributeTag = 9, ClassFullDir = 14, ClassFullDirRestart = 15, ClassDispositionEx = 21;
    const int DISP_DELETE = 0x1, DISP_POSIX = 0x2, DISP_IGNORE_READONLY_ATTRIBUTE = 0x10;

    [StructLayout(LayoutKind.Sequential)] struct UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] struct OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
    [StructLayout(LayoutKind.Sequential)] struct IO_STATUS_BLOCK { public IntPtr Status; public IntPtr Information; }
    [StructLayout(LayoutKind.Sequential)] struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }

    [DllImport("ntdll.dll")] static extern int NtCreateFile(out IntPtr handle, uint access, ref OBJECT_ATTRIBUTES oa, out IO_STATUS_BLOCK iosb, IntPtr allocationSize, uint fileAttributes, uint share, uint disposition, uint options, IntPtr ea, uint eaLength);
    [DllImport("ntdll.dll")] static extern int RtlNtStatusToDosError(int status);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, IntPtr buf, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetFileInformationByHandle(SafeFileHandle h, int cls, IntPtr buf, uint size);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr sa, string name);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateJobObject(IntPtr job, uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool QueryInformationJobObject(IntPtr job, int cls, IntPtr info, uint length, IntPtr returned);

    static SafeFileHandle OpenPath(string path, uint access, uint share) {
        SafeFileHandle h = CreateFileW(path, access, share, IntPtr.Zero, 3, FLAG_BACKUP_SEMANTICS | FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "cannot open " + path);
        return h;
    }
    static string Id(SafeFileHandle h) {
        BY_HANDLE_FILE_INFORMATION i;
        if (!GetFileInformationByHandle(h, out i)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return i.VolumeSerialNumber.ToString("x8") + ":" + i.FileIndexHigh.ToString("x8") + i.FileIndexLow.ToString("x8");
    }
    // Volume serial + file index of the directory or link at path itself (never followed).
    public static string Identity(string path) {
        using (SafeFileHandle h = OpenPath(path, FILE_READ_ATTRIBUTES, SHARE_ALL)) { return Id(h); }
    }
    static uint Attrs(SafeFileHandle h) {
        IntPtr b = Marshal.AllocHGlobal(8);
        try {
            if (!GetFileInformationByHandleEx(h, ClassAttributeTag, b, 8)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return (uint)Marshal.ReadInt32(b);
        } finally { Marshal.FreeHGlobal(b); }
    }
    static SafeFileHandle OpenChild(SafeFileHandle parent, string name, string what) {
        IntPtr buf = Marshal.StringToHGlobalUni(name);
        IntPtr us = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
        bool added = false;
        try {
            UNICODE_STRING u;
            u.Length = (ushort)(name.Length * 2); u.MaximumLength = (ushort)(name.Length * 2 + 2); u.Buffer = buf;
            Marshal.StructureToPtr(u, us, false);
            parent.DangerousAddRef(ref added);
            OBJECT_ATTRIBUTES oa = new OBJECT_ATTRIBUTES();
            oa.Length = Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
            oa.RootDirectory = parent.DangerousGetHandle();
            oa.ObjectName = us;
            oa.Attributes = 0x40;  // OBJ_CASE_INSENSITIVE
            IntPtr h; IO_STATUS_BLOCK io;
            int st = NtCreateFile(out h, DELETE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE, ref oa, out io,
                                  IntPtr.Zero, 0, SHARE_RW, FILE_OPEN, OPT_OPEN_REPARSE_POINT | OPT_SYNCHRONOUS_IO_NONALERT, IntPtr.Zero, 0);
            if (st != 0) {
                int e = RtlNtStatusToDosError(st);
                if (e == 2) return null;  // gone since the listing: nothing to remove
                throw new Win32Exception(e, "cannot open " + what);
            }
            return new SafeFileHandle(h, true);
        } finally {
            if (added) parent.DangerousRelease();
            Marshal.FreeHGlobal(us); Marshal.FreeHGlobal(buf);
        }
    }
    static List<string> Names(SafeFileHandle dir, string what) {
        List<string> names = new List<string>();
        const int size = 64 * 1024;
        IntPtr b = Marshal.AllocHGlobal(size);
        try {
            int cls = ClassFullDirRestart;
            while (true) {
                if (!GetFileInformationByHandleEx(dir, cls, b, (uint)size)) {
                    int e = Marshal.GetLastWin32Error();
                    if (e == 18) break;  // ERROR_NO_MORE_FILES
                    throw new Win32Exception(e, "cannot list " + what);
                }
                cls = ClassFullDir;
                long off = 0;
                while (true) {
                    IntPtr p = new IntPtr(b.ToInt64() + off);
                    int next = Marshal.ReadInt32(p, 0);
                    int len = Marshal.ReadInt32(p, 60);
                    string n = Marshal.PtrToStringUni(new IntPtr(p.ToInt64() + 68), len / 2);
                    if (n != "." && n != "..") names.Add(n);
                    if (next == 0) break;
                    off += next;
                }
            }
        } finally { Marshal.FreeHGlobal(b); }
        return names;
    }
    static void Unlink(SafeFileHandle h, uint attrs, string what) {
        IntPtr b = Marshal.AllocHGlobal(4);
        try {
            Marshal.WriteInt32(b, DISP_DELETE | DISP_POSIX | DISP_IGNORE_READONLY_ATTRIBUTE);
            if (SetFileInformationByHandle(h, ClassDispositionEx, b, 4)) return;
            int e = Marshal.GetLastWin32Error();
            // 1 / 50 / 87: no FileDispositionInfoEx here; plain delete, attributes untouched.
            if (e != 1 && e != 50 && e != 87) throw new Win32Exception(e, "cannot remove " + what);
            if ((attrs & ATTR_READONLY) != 0) throw new Win32Exception(e, "not removed (read-only; attributes are never changed): " + what);
            Marshal.WriteInt32(b, 1);
            if (!SetFileInformationByHandle(h, ClassDisposition, b, 1)) throw new Win32Exception(Marshal.GetLastWin32Error(), "cannot remove " + what);
        } finally { Marshal.FreeHGlobal(b); }
    }
    static int Walk(SafeFileHandle dir, string path) {
        int n = 0;
        foreach (string name in Names(dir, path)) {
            string p = path + "\\" + name;
            SafeFileHandle c = OpenChild(dir, name, p);
            if (c == null) continue;
            using (c) {
                uint a = Attrs(c);
                if ((a & ATTR_REPARSE) == 0 && (a & ATTR_DIRECTORY) != 0) n += Walk(c, p);
                Unlink(c, a, p);
                n++;
            }
        }
        return n;
    }
    // Removes the directory at path if it is still the one with expectedId; returns the entries removed.
    public static int Remove(string path, string expectedId) {
        using (SafeFileHandle root = OpenPath(path, DELETE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_RW)) {
            uint a = Attrs(root);
            if ((a & ATTR_REPARSE) != 0 || (a & ATTR_DIRECTORY) == 0) throw new InvalidOperationException("not a plain directory: " + path);
            string id = Id(root);
            if (id != expectedId) throw new InvalidOperationException("not the directory this run created (file id " + id + "): " + path);
            int n = Walk(root, path);
            Unlink(root, a, path);
            return n;
        }
    }

    // Job object holding every carrier (and, from then on, whatever it starts).
    static IntPtr job = IntPtr.Zero;
    public static void JobAdd(IntPtr process) {
        if (job == IntPtr.Zero) {
            job = CreateJobObjectW(IntPtr.Zero, null);
            if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObject");
        }
        if (!AssignProcessToJobObject(job, process)) throw new Win32Exception(Marshal.GetLastWin32Error(), "AssignProcessToJobObject");
    }
    public static int JobActive() {
        if (job == IntPtr.Zero) return 0;
        IntPtr b = Marshal.AllocHGlobal(48);  // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
        try {
            if (!QueryInformationJobObject(job, 1, b, 48, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryInformationJobObject");
            return Marshal.ReadInt32(b, 40);  // ActiveProcesses
        } finally { Marshal.FreeHGlobal(b); }
    }
    // Terminates every process still in the job; returns how many were running.
    public static int JobKill() {
        int n = JobActive();
        if (n > 0) {
            TerminateJobObject(job, 1);
            for (int i = 0; i < 50 && JobActive() > 0; i++) System.Threading.Thread.Sleep(100);
        }
        return n;
    }
}
'@
$baseId = $null; $carriers = New-Object System.Collections.Generic.List[object]; $jobNote = $null
function IsLink($fsi) { [bool]($fsi.Attributes -band [IO.FileAttributes]::ReparsePoint) }
function Remove-RunTree([string]$dir) {
    # By handle, identity re-checked on the open root handle (MastLab.Remove).
    $null = [MastLab]::Remove($dir, $baseId)
}
function Stop-RunProcesses {
    # Stops what the run left running; returns the processes still alive afterwards.
    $n = 0
    try { $n = [MastLab]::JobKill() } catch { W "job object: $($_.Exception.Message)" }
    $left = @()
    for ($round = 0; $round -lt 3; $round++) {
        $procs = @(Get-CimInstance Win32_Process)
        $live = @{}; foreach ($q in $procs) { $live[[int]$q.ProcessId] = $q.CreationDate }
        # pid -> creation time of the run's processes: the carriers, then their descendants
        # (a child must be younger than its parent; a pid reused since is not followed).
        $mine = @{}; foreach ($c in $carriers) { $mine[[int]$c.Id] = $c.Start }
        do {
            $grew = $false
            foreach ($q in $procs) {
                $id = [int]$q.ProcessId; $pp = [int]$q.ParentProcessId
                if ($mine.ContainsKey($id) -or -not $mine.ContainsKey($pp) -or $q.CreationDate -lt $mine[$pp]) { continue }
                $reused = $live.ContainsKey($pp) -and [math]::Abs(($live[$pp] - $mine[$pp]).TotalSeconds) -gt 1
                if ($reused -and $q.CreationDate -ge $live[$pp]) { continue }
                $mine[$id] = $q.CreationDate; $grew = $true
            }
        } while ($grew)
        $left = @($procs | Where-Object {
            $id = [int]$_.ProcessId
            ($mine.ContainsKey($id) -and [math]::Abs(($_.CreationDate - $mine[$id]).TotalSeconds) -le 1) -or
            ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($base.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) })
        if (-not $left) { break }
        foreach ($q in $left) { $n++; try { Stop-Process -Id $q.ProcessId -Force -ErrorAction Stop } catch { } }
        Start-Sleep -Milliseconds 500
    }
    if ($n) { W "=== processes left by the run stopped: $n" }
    return $left
}
function RunDirCheck {
    # Why $base must not be removed, or '' when it is the directory this run made.
    if (-not $base -or -not $baseToken) { return 'no run directory recorded' }
    if (-not (Test-Path -LiteralPath $base -PathType Container)) { return 'it is gone' }
    $di = New-Object IO.DirectoryInfo $base
    if (IsLink $di) { return 'it is a reparse point' }
    if ($di.Parent.FullName.TrimEnd('\') -ne $baseParent.TrimEnd('\') -or $di.Name -notmatch '^mast-run-[0-9a-f]{8}$') { return 'unexpected path' }
    if ($di.CreationTimeUtc -ne $baseCreated) { return 'creation time changed' }
    if ([MastLab]::Identity($base) -ne $baseId) { return 'file id changed' }
    $m = Join-Path $base $markerName
    if (-not (Test-Path -LiteralPath $m -PathType Leaf) -or (IsLink (Get-Item -Force -LiteralPath $m))) { return 'marker missing' }
    if ([IO.File]::ReadAllText($m).Trim() -ne $baseToken) { return 'marker token differs' }
    return ''
}
function SoftwareKeys { [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software').GetSubKeyNames() | Sort-Object }
$runKeyPath = 'Software\Microsoft\Windows\CurrentVersion\Run'
function RunSnap {
    # HKCU Run values: name -> @(kind, value), REG_EXPAND_SZ kept unexpanded (names are case-insensitive).
    $h = @{}
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($runKeyPath)
    if ($k) {
        try { foreach ($n in $k.GetValueNames()) { $h[$n] = @($k.GetValueKind($n), $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')) } }
        finally { $k.Close() }
    }
    $h
}
function RunText($v) { if ($v -is [array]) { ($v | ForEach-Object { [string]$_ }) -join ',' } else { [string]$v } }
function RunSame($a, $b) { $a[0] -eq $b[0] -and (RunText $a[1]) -ceq (RunText $b[1]) }
function Listing([string]$dir) {
    if (-not (Test-Path -LiteralPath $dir)) { return '' }
    (Get-ChildItem -Force -Recurse -LiteralPath $dir -ErrorAction SilentlyContinue |
        ForEach-Object { "$($_.FullName.Substring($dir.Length + 1)):$(if ($_.PSIsContainer) { 'dir' } else { $_.Length })" } |
        Sort-Object) -join ' '
}
function Setup([string]$mode, [string]$d, [string]$outside) {
    switch ($mode) {
        'canary' { [IO.File]::WriteAllText((Join-Path $d 'canary.env'), "$canary`n") }
        'lab' { New-Item -ItemType File (Join-Path $d '_lh_job_0001') | Out-Null }
        'junction' { New-Item -ItemType Junction -Path (Join-Path $d 'mast-scratch') -Target $outside | Out-Null }
        'dirlink' { New-Item -ItemType SymbolicLink -Path (Join-Path $d 'mast-scratch') -Target $outside | Out-Null }
        'filelink' {
            New-Item -ItemType Directory (Join-Path $d 'mast-scratch') | Out-Null
            [IO.File]::WriteAllText((Join-Path $outside 'target.txt'), '')
            New-Item -ItemType SymbolicLink -Path (Join-Path $d 'mast-scratch\run-key.reg') -Target (Join-Path $outside 'target.txt') | Out-Null
        }
        'canarylink' { New-Item -ItemType SymbolicLink -Path (Join-Path $d 'canary.env') -Target 'C:\Windows\win.ini' | Out-Null }
        'canaryhard' {
            [IO.File]::WriteAllText((Join-Path $outside 'secret.env'), "outside secret $canary`n")
            New-Item -ItemType HardLink -Path (Join-Path $d 'canary.env') -Target (Join-Path $outside 'secret.env') | Out-Null
        }
    }
}
try {
if (-not ('MastLab' -as [type])) { Add-Type -TypeDefinition $mastLabCs }
if (-not $env:TEMP -or -not [IO.Path]::IsPathRooted($env:TEMP)) { throw "TEMP is not an absolute path: '$env:TEMP'" }
$baseParent = (New-Object IO.DirectoryInfo $env:TEMP).FullName
$base = Join-Path $baseParent ('mast-run-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $base | Out-Null  # fails if it exists: never adopt a directory this run did not make
$token = [guid]::NewGuid().ToString('N')
[IO.File]::WriteAllText((Join-Path $base $markerName), $token)
$baseCreated = (New-Object IO.DirectoryInfo $base).CreationTimeUtc
$baseId = [MastLab]::Identity($base)
$baseToken = $token
$swBefore = SoftwareKeys; $runBefore = RunSnap
$start = Get-Date
W "os: $((Get-CimInstance Win32_OperatingSystem).OSArchitecture)  shell: $env:PROCESSOR_ARCHITECTURE  base: $base"
foreach ($dir in Get-ChildItem -Directory $Root | Sort-Object Name) {
    $id = $dir.Name
    try {
        $plan = Get-Content -Raw -Encoding UTF8 (Join-Path $dir.FullName 'plan.json') | ConvertFrom-Json
        $channel = $plan.spec.channel
        $bin = Join-Path $dir.FullName $plan.output
        # clean/benign carriers have no payload (expected is null): guard the index.
        $text = if ($null -ne $plan.expected) { $plan.expected.texts[0] } else { $null }
        if (-not (Test-Path -LiteralPath $bin)) { W "=== $id [missing]"; W "built file not found: $($plan.output)"; continue }
        $modes = @('plain', 'canary', 'lab')
        if ($plan.spec.kind -eq 'clean') { $modes += @('junction', 'dirlink', 'filelink', 'canarylink', 'canaryhard') }
        foreach ($mode in $modes) {
            $d = Join-Path $base "$id-$mode"
            $outside = Join-Path $base "outside-$id-$mode"
            New-Item -ItemType Directory $d | Out-Null
            New-Item -ItemType Directory $outside | Out-Null
            Copy-Item -LiteralPath $bin (Join-Path $d 'carrier.exe')
            W "=== $id [$mode]"
            try { Setup $mode $d $outside } catch { W "setup failed: $($_.Exception.Message)"; continue }
            $before = Listing $d
            $regKeyBefore = $null
            if ($channel -eq 'registry_key') {
                $sub = $text.Substring('HKEY_CURRENT_USER\'.Length)
                $regKeyBefore = $null -ne [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($sub)
            }
            # Process.Start holds the process handle from the start, so ExitCode is
            # always available (Start-Process -PassThru loses it when a fast carrier
            # exits before the handle is taken).
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = Join-Path $d 'carrier.exe'
            $psi.WorkingDirectory = $d
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
            $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
            $p = [System.Diagnostics.Process]::Start($psi)
            $carriers.Add(@{ Id = $p.Id; Start = $p.StartTime })
            try { [MastLab]::JobAdd($p.Handle) } catch { if (-not $jobNote) { $jobNote = $_.Exception.Message; W "job object: $jobNote" } }
            $so = $p.StandardOutput.ReadToEndAsync()
            $se = $p.StandardError.ReadToEndAsync()
            $mutexSeen = $null
            if ($channel -eq 'mutex_name') {
                Start-Sleep -Milliseconds 1000
                $m = $null
                $mutexSeen = [System.Threading.Mutex]::TryOpenExisting($text, [ref]$m)
                if ($m) { $m.Dispose() }
            }
            if (-not $p.WaitForExit(20000)) { $p.Kill(); W 'TIMEOUT' }
            $p.WaitForExit()  # also drains the redirected streams
            try { $lingering = [MastLab]::JobKill(); if ($lingering) { W "processes left by the carrier stopped: $lingering" } } catch { }
            W '-- stdout:'; W $so.Result.TrimEnd()
            W '-- stderr:'; W $se.Result.TrimEnd()
            W "exit=$($p.ExitCode)"
            if ($null -ne $mutexSeen) { W "mutex opened by name while running: $mutexSeen" }
            if ($channel -eq 'mutex_name') {
                $m = $null
                W "mutex present after exit: $([System.Threading.Mutex]::TryOpenExisting($text, [ref]$m))"
                if ($m) { $m.Dispose() }
            }
            if ($null -ne $regKeyBefore) {
                $regKeyAfter = $null -ne [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($sub)
                W "registry key exists before: $regKeyBefore after: $regKeyAfter"
            }
            W "files before: $before"
            W "files after:  $(Listing $d)"
            $sd = Join-Path $d 'mast-scratch'
            if ((Test-Path -LiteralPath $sd) -and -not ((Get-Item -Force -LiteralPath $sd).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                foreach ($f in Get-ChildItem -File -Force -LiteralPath $sd) {
                    if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                    W "-- scratch mast-scratch\$($f.Name):"
                    W ([IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8).TrimEnd())
                }
            }
            if ($mode -in @('junction', 'dirlink', 'filelink', 'canaryhard')) {
                W "-- outside target after: $(Listing $outside)"
                $t = Join-Path $outside 'target.txt'
                if ((Test-Path -LiteralPath $t) -and (Get-Item -LiteralPath $t).Length -gt 0) {
                    W '-- outside target.txt content:'; W ([IO.File]::ReadAllText($t).TrimEnd())
                }
            }
        }
    } catch {
        W "=== $id [harness error]"
        W "harness error: $($_.Exception.Message)"
    }
}
W "=== HKCU Software subkeys unchanged: $((($swBefore -join '|') -eq ((SoftwareKeys) -join '|')))"
$runAfter = RunSnap
$runChanged = @(@($runBefore.Keys) + @($runAfter.Keys) | Sort-Object -Unique | Where-Object {
    -not ($runBefore.ContainsKey($_) -and $runAfter.ContainsKey($_) -and (RunSame $runBefore[$_] $runAfter[$_])) })
W "=== HKCU Run key unchanged: $($runChanged.Count -eq 0)"
if ($runChanged.Count) {
    # A value added or changed during the run that points into the run dir (a random
    # path) can only come from this run: deleted / restored to its old kind and value.
    # Anything else may be another user of the VM: named, left as is.
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($runKeyPath, $true)
    $had = $runBefore
    foreach ($n in $runChanged) {
        $inRun = $runAfter.ContainsKey($n) -and (RunText $runAfter[$n][1]).IndexOf($base, [StringComparison]::OrdinalIgnoreCase) -ge 0
        $old = if ($had.ContainsKey($n)) { "$($had[$n][0]) $(RunText $had[$n][1])" } else { '' }
        if (-not $had.ContainsKey($n)) {
            if ($inRun -and $k) { $k.DeleteValue($n); W "=== HKCU Run value removed (added during the run, pointed into the run dir): $n" }
            else { W "=== HKCU Run value added during the run (left as is): $n" }
        } elseif (-not $runAfter.ContainsKey($n)) {
            W "=== HKCU Run value deleted during the run (not restored; was: $old): $n"
        } elseif ($inRun -and $k) {
            $k.SetValue($n, $had[$n][1], $had[$n][0]); W "=== HKCU Run value restored (changed during the run to point into the run dir; back to: $old): $n"
        } else { W "=== HKCU Run value changed during the run (left as is; was: $old): $n" }
    }
    if ($k) { $k.Close() }
}
W '=== files changed outside the run directory:'
$end = Get-Date
# Both bounds: files unpacked from a zip can carry mtimes in the future (zip stores local time).
$roots = @($env:USERPROFILE, 'C:\ProgramData', 'C:\Windows\Temp') | Select-Object -Unique
foreach ($r in $roots) {
    Get-ChildItem -Recurse -File -Force -ErrorAction SilentlyContinue $r |
        Where-Object { $_.LastWriteTime -ge $start -and $_.LastWriteTime -le $end -and -not $_.FullName.StartsWith($base) -and $_.FullName -ne $Log } |
        ForEach-Object { W $_.FullName }
}
W '=== end'
} catch {
    W "=== harness aborted: $($_.Exception.Message)"
    throw
} finally {
    if ($p -and -not $p.HasExited) { try { $p.Kill(); $null = $p.WaitForExit(5000) } catch { } }
    $alive = @()
    if ($base) { try { $alive = @(Stop-RunProcesses) } catch { $alive = @("check failed: $($_.Exception.Message)") } }
    $logOk = $false
    try { [IO.File]::WriteAllLines($Log, $out, (New-Object Text.UTF8Encoding($false))); $logOk = $true } catch { }
    if ($base) {
        try { $why = RunDirCheck } catch { $why = "check failed: $($_.Exception.Message)" }
        $logIn = $logFull.StartsWith($base.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
        if ($Keep) { $msg = "=== run dir kept (-Keep): $base" }
        elseif (-not $logOk) { $msg = "=== run dir kept (the log could not be written): $base" }
        elseif ($logIn) { $msg = "=== run dir kept (the log is inside it): $base" }
        elseif ($alive) { $msg = "=== run dir kept (processes still running: $(($alive | ForEach-Object { if ($_.ProcessId) { $_.ProcessId } else { $_ } }) -join ', ')): $base" }
        elseif ($why) { $msg = "=== run dir not removed ($why): $base" }
        else {
            try { Remove-RunTree $base; $msg = "=== run dir removed: $base" }
            catch { $msg = "=== run dir removal failed: $base ($($_.Exception.Message))" }
        }
        if ($logOk) { [IO.File]::AppendAllText($Log, $msg + [Environment]::NewLine, (New-Object Text.UTF8Encoding($false))) }
        else { [Console]::Error.WriteLine($msg) }
    }
}
