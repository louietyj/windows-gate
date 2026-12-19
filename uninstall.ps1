# Windows Gate uninstaller: Apps & features runs it from the install folder.
# Tells the relay this PC is leaving, stops the app, and removes everything install.ps1 added.
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Data = Join-Path $env:LOCALAPPDATA "WindowsGate"
Write-Host "Uninstalling Windows Gate"

if (Test-Path "$Data\box.key") {
    & "$Root\uv\uv.exe" run --locked --script "$Root\app\gate.py" --app --leave
}
if (Test-Path "$Data\gate.pid") {
    Stop-Process -Id (Get-Content "$Data\gate.pid").Split(" ")[0] -Force -ErrorAction SilentlyContinue
}
Remove-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "Windows Gate" -ErrorAction SilentlyContinue
Remove-Item (Join-Path ([Environment]::GetFolderPath("Programs")) "Windows Gate.lnk") -ErrorAction SilentlyContinue
Remove-Item "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WindowsGate" -Recurse -ErrorAction SilentlyContinue
Start-Sleep 2   # the stopped gate's children (windows-mcp, the bridge) exit with it
Remove-Item -Recurse -Force $Data -ErrorAction SilentlyContinue
# This script runs from inside $Root, so the folder goes once it has exited.
Start-Process cmd.exe -WindowStyle Hidden -ArgumentList "/c", "timeout /t 3 >nul & rmdir /s /q `"$Root`""
Write-Host "Done. Windows Gate is removed, and this PC has left the gate."
