# windows-gate: join this PC to Louie's gate, so cloud Claude can ask to use it.
#
#   irm https://raw.githubusercontent.com/louietyj/windows-gate/main/join.ps1 | iex
#
# asks for a name and how long the PC stays joined, then shows a code that Louie
# approves at https://gate.louietyj.me/approve. Unattended, or to remove everything:
#
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/louietyj/windows-gate/main/join.ps1))) -Name shadow -Lifetime close
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/louietyj/windows-gate/main/join.ps1))) -Cleanup
#
# Needs no admin rights. Everything it installs lives in %LOCALAPPDATA%\windows-gate.
param(
    [string]$Name,
    [string]$Lifetime,          # close | idle:2h | 12h | forever
    [switch]$Chrome,
    [string]$Ref = "main",
    [string]$Relay = "https://gate.louietyj.me",
    [switch]$Cleanup
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # Invoke-WebRequest crawls with its progress bar on
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# uv, pinned: PyPI's Windows wheel is a zip holding uv.exe, uvw.exe and uvx.exe.
$UvVersion = "0.14.0"
$UvWheel = "https://files.pythonhosted.org/packages/bf/58/06a44d31faa6c149eb8ff52b5f8788a1a7ab49a99600d648c49c96d0f53d/uv-0.14.0-py3-none-win_amd64.whl"
$UvSha256 = "bf2aa77b0798ddc74520593c4a89f37deca603761eec08a792587a934f42ecb3"
$Files = "gate.py", "gate.py.lock", "mcp_windows.py", "pinchtab_windows.py", "relay_link.py"
$Root = Join-Path $env:LOCALAPPDATA "windows-gate"
$UvDir = Join-Path $Root "uv"
$App = Join-Path $Root "app"

function Say($text) { Write-Host "  $text" }

if ($Cleanup) {
    Get-ScheduledTask -TaskName "windows-gate-*" -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-ScheduledTask -TaskName $_.TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false
        Say "Removed the logon task $($_.TaskName)."
    }
    $startup = Join-Path ([Environment]::GetFolderPath("Startup")) "windows-gate-*.lnk"
    Remove-Item $startup -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $Root, (Join-Path $env:TEMP "windows-gate-*") -ErrorAction SilentlyContinue
    if (Test-Path $Root) {
        Say "Some files are still in use: quit the gate (tray icon > Quit) and run this again."
    } else {
        Say "Removed $Root."
    }
    Say "If this PC is still listed at $Relay/boxes, remove it there."
    return
}

function Ask($question, $default) {
    $a = Read-Host "  $question [$default]"
    if ([string]::IsNullOrWhiteSpace($a)) { return $default }
    return $a.Trim()
}

Write-Host ""
Write-Host "Windows Gate: join this PC"
if (-not $Name) {
    $guess = ($env:COMPUTERNAME.ToLower() -replace "[^a-z0-9-]", "-") -replace "^[^a-z]+", ""
    if (-not $guess) { $guess = "pc" }
    if ($guess.Length -gt 20) { $guess = $guess.Substring(0, 20) }
    $Name = Ask "Name for this PC" $guess
}
if ($Name -cnotmatch "^[a-z][a-z0-9-]{0,19}$") {
    throw "The name must be lowercase letters, digits and dashes, start with a letter, and be at most 20 long."
}
if (-not $Lifetime) {
    Say "Stay joined:  1) until this window closes   2) until 2 h idle"
    Say "              3) for 12 h                   4) forever (starts at logon)"
    $c = Ask "Choice" "1"
    $Lifetime = @{ "1" = "close"; "2" = "idle:2h"; "3" = "12h"; "4" = "forever" }[$c]
    if (-not $Lifetime) { $Lifetime = $c }
}
if (-not $PSBoundParameters.ContainsKey("Chrome") -and -not $PSBoundParameters.ContainsKey("Name")) {
    $Chrome = (Ask "Let Claude use Chrome on this PC? (y/N)" "n") -match "^[yY]"
}
$Forever = $Lifetime -eq "forever"
Write-Host ""

# Anything shorter than forever keeps uv's cache and Python in $Root too, so -Cleanup
# (or deleting the folder) leaves nothing behind.
if (-not $Forever) {
    $env:UV_CACHE_DIR = Join-Path $Root "cache"
    $env:UV_PYTHON_INSTALL_DIR = Join-Path $Root "python"
}

$uv = Join-Path $UvDir "uv.exe"
if (-not (Test-Path $uv) -or -not ((& $uv --version) -match [regex]::Escape($UvVersion))) {
    $tmp = Join-Path $env:TEMP ("uv-" + [guid]::NewGuid())
    $zip = "$tmp.zip"
    Invoke-WebRequest $UvWheel -OutFile $zip -UseBasicParsing
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $UvSha256) {
        Remove-Item $zip
        throw "The uv download failed its SHA-256 check (got $hash). Nothing was installed."
    }
    Expand-Archive $zip $tmp
    New-Item -ItemType Directory -Force $UvDir | Out-Null
    Copy-Item (Join-Path $tmp "uv-$UvVersion.data\scripts\*.exe") $UvDir -Force
    Remove-Item -Recurse -Force $zip, $tmp
}
Say ("uv $UvVersion " + "." * 24 + " sha256 ok (no admin)")

# The gate's files, all from one commit, so a push mid-download can't mix versions.
try {
    $sha = Invoke-RestMethod "https://api.github.com/repos/louietyj/windows-gate/commits/$Ref" `
        -Headers @{ Accept = "application/vnd.github.sha"; "User-Agent" = "windows-gate-join" }
    $sha = "$sha".Trim()
} catch {
    $sha = $Ref
}
New-Item -ItemType Directory -Force $App | Out-Null
foreach ($f in $Files) {
    Invoke-WebRequest "https://raw.githubusercontent.com/louietyj/windows-gate/$sha/$f" -OutFile (Join-Path $App $f) -UseBasicParsing
}
Set-Content (Join-Path $App "VERSION") $sha.Substring(0, [Math]::Min(12, $sha.Length))
Say ("windows-gate @ " + $sha.Substring(0, [Math]::Min(7, $sha.Length)) + " " + "." * 15 + " locked dependencies")

$gateArgs = @("run", "--locked", "--script", (Join-Path $App "gate.py"), "--box", $Name, "--lifetime", $Lifetime,
              "--relay", $Relay, "--uvx", (Join-Path $UvDir "uvx.exe"))
if ($Chrome) { $gateArgs += "--chrome" }

if ($Forever) {
    # A logon task, as Louie, interactive: the dialogs need his desktop.
    $quoted = ($gateArgs | ForEach-Object { if ($_ -match "\s") { "`"$_`"" } else { $_ } }) -join " "
    $task = "windows-gate-$Name"
    $user = "$env:USERDOMAIN\$env:USERNAME"
    try {
        $action = New-ScheduledTaskAction -Execute (Join-Path $UvDir "uvw.exe") -Argument $quoted
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Settings $settings `
            -Principal $principal -Force | Out-Null
        # On a re-run (an update) the task may still count as running, and IgnoreNew would skip the
        # start; the new gate then replaces the old one itself.
        Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName $task
        Say "Installed the logon task $task, and started it."
    } catch {
        # Some PCs refuse a task without admin rights; a Startup shortcut needs none.
        $lnk = Join-Path ([Environment]::GetFolderPath("Startup")) "$task.lnk"
        $s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
        $s.TargetPath = Join-Path $UvDir "uvw.exe"
        $s.Arguments = $quoted
        $s.Save()
        Start-Process -FilePath (Join-Path $UvDir "uvw.exe") -ArgumentList $quoted
        Say "Installed a Startup shortcut (no task allowed here), and started it."
    }
    Write-Host ""
    Say "A window on this PC shows the join code. Approve it at $Relay/approve."
    Say "You can close this window."
    return
}

Say "Starting. The first run downloads Python and windows-mcp, which takes a minute."
Say "Closing this window takes this PC off the gate."
& $uv @gateArgs --parent-pid $PID
Write-Host ""
Say "The gate stopped. To remove what this left on the PC:"
Say "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/louietyj/windows-gate/main/join.ps1))) -Cleanup"
