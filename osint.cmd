@echo off
setlocal
chcp 65001 >nul
py "%~dp0osint_hub.py" %*
