@echo off
call "%~dp0build.bat"
if %errorlevel% equ 0 (
    cd /d "%~dp0build"
    CyberGuard.exe
)
