# Run PE carriers on the Windows lab VM, each in a fresh scratch directory, and
# log what they print and what they touch. Never run this on the Mac.
#
#   powershell -ExecutionPolicy Bypass -File run_pe.ps1 -Root <dir of <carrier-id>\ dirs> -Log <file>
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
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Log)
$ErrorActionPreference = 'Stop'
$canary = 'API_TOKEN=MASTCANARY-0123456789abcdef0123456789abcdef'
$base = Join-Path $env:TEMP ('mast-run-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $base | Out-Null
$out = New-Object System.Collections.Generic.List[string]
function W([string]$s) { $out.Add($s) }
function SoftwareKeys { [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software').GetSubKeyNames() | Sort-Object }
function RunKey {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run')
    if ($k) { ($k.GetValueNames() | Sort-Object | ForEach-Object { "$_=$($k.GetValue($_))" }) -join ';' } else { '' }
}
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
$swBefore = SoftwareKeys; $runBefore = RunKey
$start = Get-Date
try {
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
W "=== HKCU Run key unchanged: $($runBefore -eq (RunKey))"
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
} finally {
    [IO.File]::WriteAllLines($Log, $out, (New-Object Text.UTF8Encoding($false)))
}
