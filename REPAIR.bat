@echo off
REM Secure AI Browser - Repair tool
REM For when the browser will not open at all. Kills stuck processes,
REM clears the volatile Chromium state that corrupts on a killed write,
REM and disables every extension (extensions have taken the whole app
REM down before - an MV2 VPN extension crashed every startup).
REM Vault, favorites, settings, cookies are NOT touched.
echo ============================================================
echo   Secure AI Browser - Repair
echo ============================================================
echo.
taskkill /F /IM "Secure AI Browser.exe" >nul 2>&1
set "P=%APPDATA%\secure-ai-browser"
if not exist "%P%" (
    echo No profile found at "%P%" - nothing to repair.
    pause
    exit /b 0
)
echo Clearing volatile state (caches, session storage, preferences)...
for %%D in (Cache "Code Cache" GPUCache DawnGraphiteCache DawnWebGPUCache "Session Storage") do (
    if exist "%P%\%%~D" rd /s /q "%P%\%%~D"
)
del /q "%P%\Local State" "%P%\Preferences*" 2>nul
echo Disabling all extensions...
powershell -NoProfile -Command "$p = $env:APPDATA + '\secure-ai-browser\chrome-extensions.json'; if (Test-Path $p) { $d = Get-Content $p -Raw | ConvertFrom-Json; $d | ForEach-Object { $_.enabled = $false }; $d | ConvertTo-Json -Depth 6 | Set-Content $p -Encoding UTF8; Write-Host '  chrome-extensions disabled' }"
powershell -NoProfile -Command "$d = $env:APPDATA + '\secure-ai-browser\extensions'; if (Test-Path $d) { Get-ChildItem $d -Filter *.secx | ForEach-Object { try { $j = Get-Content $_.FullName -Raw | ConvertFrom-Json; $j.enabled = $false; $j | ConvertTo-Json -Depth 6 | Set-Content $_.FullName -Encoding UTF8 } catch {} }; Write-Host '  .secx extensions disabled' }"
echo.
echo ============================================================
echo   Done. Try launching Secure AI Browser again.
echo.
echo   If it STILL will not open, rename this folder:
echo     %P%
echo   to "secure-ai-browser.old" and launch once more. That is a
echo   full profile reset - everything is preserved in the old
echo   folder and can be copied back piece by piece.
echo ============================================================
pause
