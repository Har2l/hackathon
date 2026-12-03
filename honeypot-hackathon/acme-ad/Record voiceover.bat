@echo off
rem Records the Acme ad voiceover with the built-in Windows voice.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0narration.ps1"
