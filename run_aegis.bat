@echo off
title Aegisstatic v1.0 - Static PE & YARA-X Malware Analyzer
python aegis_gui.py
if %ERRORLEVEL% NEQ 0 pause
