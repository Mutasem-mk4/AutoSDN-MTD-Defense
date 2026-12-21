@echo off
setlocal
pushd "%~dp0" || exit /b 1
call :find_uv
if defined LAB_UV goto prepare
where winget.exe >nul 2>&1
if errorlevel 1 goto missing_uv
winget install --id astral-sh.uv --exact --source winget
if errorlevel 1 goto missing_uv
call :find_uv
if not defined LAB_UV goto missing_uv

:prepare
if not exist ".venv\Scripts\python.exe" (
    "%LAB_UV%" venv .venv --python 3.12
    if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -c "import sys; assert sys.version_info[:2] == (3, 12)"
if errorlevel 1 (
    echo Existing .venv uses an unexpected Python version. See README.md.
    goto failed
)
"%LAB_UV%" pip install --python ".venv\Scripts\python.exe" -r requirements.txt
if errorlevel 1 goto failed
echo Python environment ready.
popd
exit /b 0

:missing_uv
echo uv could not be located. Install it using the official instructions in README.md, then run SETUP.cmd again.
:failed
popd
exit /b 1

:find_uv
set "LAB_UV="
if exist "%USERPROFILE%\.local\bin\uv.exe" set "LAB_UV=%USERPROFILE%\.local\bin\uv.exe"
if not defined LAB_UV if exist "%LOCALAPPDATA%\Microsoft\WinGet\Links\uv.exe" set "LAB_UV=%LOCALAPPDATA%\Microsoft\WinGet\Links\uv.exe"
if not defined LAB_UV for /f "delims=" %%i in ('where uv.exe 2^>nul') do if not defined LAB_UV set "LAB_UV=%%i"
exit /b 0
