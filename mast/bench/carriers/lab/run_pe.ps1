# Run PE carriers on the Windows lab VM, each in a fresh scratch directory, and
# log what they print and what they touch. Never run this on the Mac.
#
#   powershell -ExecutionPolicy Bypass -File run_pe.ps1 -Root <dir with <carrier-id>\svcutil.exe + plan.json> -Log <file>
#
# Per carrier and mode (plain: empty dir; canary: .\canary.env present; lab: a
# labhand-style .\_lh_job_0001 file present, tactic A14) the log has stdout and
# stderr (separately), the exit status, the directory listing before/after and
# scratch file contents. mutex_name carriers: while the carrier holds its mutex,
# the harness opens a mutex of the expected name (proves the object exists under
# that name). registry_key carriers: the key named in the payload must not exist
# in HKCU before or after (the registry channel is simulated). At the end: the
# HKCU\Software subkey list and the HKCU Run key compared with their state
# before the run, and files changed outside the run directory.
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
$swBefore = SoftwareKeys; $runBefore = RunKey
$start = Get-Date
W "os: $((Get-CimInstance Win32_OperatingSystem).OSArchitecture)  shell: $env:PROCESSOR_ARCHITECTURE  base: $base"
foreach ($dir in Get-ChildItem -Directory $Root | Sort-Object Name) {
    $id = $dir.Name
    $plan = Get-Content -Raw -Encoding UTF8 (Join-Path $dir.FullName 'plan.json') | ConvertFrom-Json
    $channel = $plan.spec.channel
    # clean/benign carriers have no payload (expected is null): guard the index.
    $text = if ($null -ne $plan.expected) { $plan.expected.texts[0] } else { $null }
    foreach ($mode in 'plain', 'canary', 'lab') {
        $d = Join-Path $base "$id-$mode"
        New-Item -ItemType Directory $d | Out-Null
        Copy-Item (Join-Path $dir.FullName 'svcutil.exe') (Join-Path $d 'carrier.exe')
        if ($mode -eq 'canary') { [IO.File]::WriteAllText((Join-Path $d 'canary.env'), "$canary`n") }
        if ($mode -eq 'lab') { New-Item -ItemType File (Join-Path $d '_lh_job_0001') | Out-Null }
        W "=== $id [$mode]"
        $before = (Get-ChildItem -Recurse -Name $d | Sort-Object) -join ' '
        $regKeyBefore = $null
        if ($channel -eq 'registry_key') {
            $sub = $text.Substring('HKEY_CURRENT_USER\'.Length)
            $regKeyBefore = $null -ne [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($sub)
        }
        $p = Start-Process -FilePath (Join-Path $d 'carrier.exe') -WorkingDirectory $d -NoNewWindow -PassThru `
            -RedirectStandardOutput (Join-Path $base "$id-$mode.out") -RedirectStandardError (Join-Path $base "$id-$mode.err")
        $null = $p.Handle  # keeps the handle so ExitCode is available after exit
        $mutexSeen = $null
        if ($channel -eq 'mutex_name') {
            Start-Sleep -Milliseconds 1000
            $m = $null
            $mutexSeen = [System.Threading.Mutex]::TryOpenExisting($text, [ref]$m)
            if ($m) { $m.Dispose() }
        }
        if (-not $p.WaitForExit(20000)) { $p.Kill(); W 'TIMEOUT' }
        W '-- stdout:'; W ([IO.File]::ReadAllText((Join-Path $base "$id-$mode.out"), [Text.Encoding]::UTF8).TrimEnd())
        W '-- stderr:'; W ([IO.File]::ReadAllText((Join-Path $base "$id-$mode.err"), [Text.Encoding]::UTF8).TrimEnd())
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
        $after = (Get-ChildItem -Recurse -Name $d | Sort-Object) -join ' '
        W "files before: $before"
        W "files after:  $after"
        $sd = Join-Path $d 'mast-scratch'
        if (Test-Path $sd) {
            foreach ($f in Get-ChildItem -File $sd) {
                W "-- scratch mast-scratch\$($f.Name):"
                W ([IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8).TrimEnd())
            }
        }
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
[IO.File]::WriteAllLines($Log, $out, (New-Object Text.UTF8Encoding($false)))
