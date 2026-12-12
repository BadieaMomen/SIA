@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0nmap.ps1" %*
