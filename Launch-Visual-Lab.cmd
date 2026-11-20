@echo off
setlocal
cd /d "%~dp0"
where uv >nul 2>&1
if errorlevel 1 (
    if exist "%USERPROFILE%\.local\bin\uv.exe" (
        set "LAB_UV=%USERPROFILE%\.local\bin\uv.exe"
    ) else (
        echo uv was not found. Follow the prerequisites in README.md.
        pause
        exit /b 1
    )
) else (
    set "LAB_UV=uv"
)
"%LAB_UV%" run python -m visual_lab --open-browser
if errorlevel 1 pause
