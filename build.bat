@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo Building RsXray (release)...
cargo build --release -p rsxray-ui

if %ERRORLEVEL% neq 0 (
    echo.
    echo [ERROR] Build failed with code %ERRORLEVEL%.
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo Build succeeded! Opening output folder...
explorer /select,"%~dp0target\release\rsxray.exe"
