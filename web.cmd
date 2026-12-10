@echo off
setlocal
chcp 65001 >nul
py -u "%~dp0webui.py" %*
