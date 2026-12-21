@echo off
setlocal
set "LAB_TOPOLOGY=%~dp0network\Five-Switch-Topology.gns3project"
if /i "%~1"=="vmware" set "LAB_TOPOLOGY=%~dp0network\VMware-Connectivity.gns3project"
set "LAB_GNS3="
if exist "%ProgramFiles%\GNS3\gns3.exe" set "LAB_GNS3=%ProgramFiles%\GNS3\gns3.exe"
if not defined LAB_GNS3 if exist "%ProgramFiles(x86)%\GNS3\gns3.exe" set "LAB_GNS3=%ProgramFiles(x86)%\GNS3\gns3.exe"
if not defined LAB_GNS3 for /f "delims=" %%i in ('where gns3.exe 2^>nul') do if not defined LAB_GNS3 set "LAB_GNS3=%%i"
if not defined LAB_GNS3 (
    echo Install GNS3 All-in-One first. See README.md.
    pause
    exit /b 1
)
if not exist "%LAB_TOPOLOGY%" (
    echo Extract the complete repository before opening GNS3.
    pause
    exit /b 1
)
start "" "%LAB_GNS3%" "%LAB_TOPOLOGY%"
exit /b %errorlevel%
