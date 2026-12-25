@echo off
rem Drop one or more EVTX files on this file, with the Hayabusa results file for them if you want to test that too, or run it without files for the window tests only.
setlocal
set "HERE=%~dp0"
if exist "%HERE%app\EvTrace.WindowsTests.exe" ("%HERE%app\EvTrace.WindowsTests.exe" %*) else (dotnet run --project "%HERE%tests\EvTrace.WindowsTests" -c Release -- %*)
pause
