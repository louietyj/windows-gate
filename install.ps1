# Windows Gate installer: lets cloud Claude ask to use this PC.
#
#   irm https://raw.githubusercontent.com/louietyj/windows-gate/main/install.ps1 | iex
#
# Installs per user (no admin) into %LOCALAPPDATA%\Programs\WindowsGate, adds a Start menu
# entry and an Apps & features entry (with Uninstall), then opens the app, which sets itself
# up on first launch. Running it again updates in place. To try it without installing:
#
#   irm https://raw.githubusercontent.com/louietyj/windows-gate/main/run.ps1 | iex
param(
    [string]$Ref = "main",
    [switch]$Portable
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # Invoke-WebRequest crawls with its progress bar on
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# uv, pinned: PyPI's Windows wheel is a zip holding uv.exe, uvw.exe and uvx.exe.
$UvVersion = "0.14.0"
$UvWheel = "https://files.pythonhosted.org/packages/bf/58/06a44d31faa6c149eb8ff52b5f8788a1a7ab49a99600d648c49c96d0f53d/uv-0.14.0-py3-none-win_amd64.whl"
$UvSha256 = "bf2aa77b0798ddc74520593c4a89f37deca603761eec08a792587a934f42ecb3"
$Repo = "louietyj/windows-gate"
$AppFiles = "^[^/\\]+[/\\]([A-Za-z0-9_]+\.py|gate\.py\.lock|windows-gate\.ico|uninstall\.ps1)$"   # app.py's APP_FILES
if ($Portable) {
    # Nothing outlives the window: uv, Python and the app all live in one temp folder.
    $Root = Join-Path $env:TEMP ("WindowsGate-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    $env:UV_CACHE_DIR = Join-Path $Root "cache"
    $env:UV_PYTHON_INSTALL_DIR = Join-Path $Root "python"
} else {
    $Root = Join-Path $env:LOCALAPPDATA "Programs\WindowsGate"
}
$UvDir = Join-Path $Root "uv"
$App = Join-Path $Root "app"
$Data = Join-Path $env:LOCALAPPDATA "WindowsGate"

function Say($text) { Write-Host "  $text" }

Write-Host ""
Write-Host ("Windows Gate: " + $(if ($Portable) { "run without installing" } else { "install" }))

Add-Type -AssemblyName System.IO.Compression.FileSystem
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
    # Not Expand-Archive: modules such as PSCX replace it with one that behaves differently.
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $tmp)
    New-Item -ItemType Directory -Force $UvDir | Out-Null
    Copy-Item (Join-Path $tmp "uv-$UvVersion.data\scripts\*.exe") $UvDir -Force
    Remove-Item -Recurse -Force $zip, $tmp
}
Say ("uv $UvVersion " + "." * 24 + " sha256 ok (no admin)")

# The app's files, all from one commit (the same set the app's own updater takes).
$sha = "$(Invoke-RestMethod "https://api.github.com/repos/$Repo/commits/$Ref" `
    -Headers @{ Accept = "application/vnd.github.sha"; "User-Agent" = "windows-gate-install" })".Trim()
$zip = Join-Path $env:TEMP ("wg-" + [guid]::NewGuid() + ".zip")
Invoke-WebRequest "https://codeload.github.com/$Repo/zip/$sha" -OutFile $zip -UseBasicParsing
New-Item -ItemType Directory -Force $App | Out-Null
$z = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    foreach ($e in $z.Entries) {
        if ($e.FullName -match $AppFiles) {
            $dest = if ($Matches[1] -eq "uninstall.ps1") { $Root } else { $App }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e, (Join-Path $dest $Matches[1]), $true)
        }
    }
} finally { $z.Dispose(); Remove-Item $zip }
Set-Content (Join-Path $App "VERSION") $sha.Substring(0, 12)
Set-Content (Join-Path $App "REF") $Ref
Say ("Windows Gate " + $sha.Substring(0, 7) + " " + "." * 19 + " locked dependencies")

$gate = Join-Path $App "gate.py"
if ($Portable) {
    Say "Starting. The first run downloads Python and windows-mcp, which takes a minute."
    Say "This PC leaves the gate when you quit Windows Gate (tray icon) or close this window."
    & $uv run --locked --script $gate --portable --parent-pid $PID --uvx (Join-Path $UvDir "uvx.exe")
    Remove-Item -Recurse -Force $Root -ErrorAction SilentlyContinue
    return
}

# This PC ran the gate before Windows Gate was an app (Louie's laptop): carry its key over so
# it stays joined without a new approval, and retire the old logon task and folder's gate.
$old = Join-Path $env:LOCALAPPDATA "mcp-windows-gate"
if ((Test-Path "$old\box.key") -and -not (Test-Path "$Data\box.key")) {
    New-Item -ItemType Directory -Force $Data | Out-Null
    foreach ($f in "box.key", "audit.jsonl") { if (Test-Path "$old\$f") { Copy-Item "$old\$f" $Data } }
    $name = (Get-Content "$old\box.key").Split(".")[1]
    @{ name = $name; chrome = $true; start_at_login = $true; auto_update = $true } | ConvertTo-Json | Set-Content "$Data\settings.json"
    if (Get-ScheduledTask -TaskName "mcp-windows-gate" -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName "mcp-windows-gate"
        Unregister-ScheduledTask -TaskName "mcp-windows-gate" -Confirm:$false
    }
    if (Test-Path "$old\gate.pid") { Stop-Process -Id (Get-Content "$old\gate.pid").Split(" ")[0] -Force -ErrorAction SilentlyContinue }
    Say "Moved this PC's existing setup over (as `"$name`"; the old logon task is gone)."
}

$uvw = Join-Path $UvDir "uvw.exe"
$launch = "run --locked --script `"$gate`" --app"
$lnk = Join-Path ([Environment]::GetFolderPath("Programs")) "Windows Gate.lnk"
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
$s.TargetPath = $uvw
$s.Arguments = $launch
$s.WorkingDirectory = $Root   # not $App: an update renames it, which a working directory blocks
$s.Description = "Lets cloud Claude ask to use this PC"
$s.IconLocation = "$App\windows-gate.ico"
$s.Save()

$key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WindowsGate"
New-Item -Path $key -Force | Out-Null
$uninstall = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$Root\uninstall.ps1`""
@{ DisplayName = "Windows Gate"; DisplayVersion = $sha.Substring(0, 7); Publisher = "louietyj"; InstallLocation = $Root
   DisplayIcon = "$App\windows-gate.ico"
   UninstallString = $uninstall; QuietUninstallString = $uninstall }.GetEnumerator() |
    ForEach-Object { New-ItemProperty -Path $key -Name $_.Key -Value $_.Value -Force | Out-Null }
foreach ($n in "NoModify", "NoRepair") { New-ItemProperty -Path $key -Name $n -Value 1 -PropertyType DWord -Force | Out-Null }
Say "Start menu entry and Apps & features entry ......... done"

# --restart: a running copy (an update, or the old gate just retired) is replaced, not shown.
Start-Process -FilePath $uvw -ArgumentList "$launch --restart" -WorkingDirectory $Root
Write-Host ""
Say "Installed. Windows Gate is starting (the first run downloads Python, about a minute);"
Say "on a new PC it asks for a name, then shows a code to approve at https://gate.louietyj.me/approve."
Say "You can close this window."
