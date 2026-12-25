@echo off
setlocal
cd /d "%~dp0"
where dotnet >nul 2>nul || (echo The .NET 10 SDK is not installed. Get it from https://dotnet.microsoft.com/download/dotnet/10.0 & pause & exit /b 1)
set "MODE=false"
set "OUT=dist\EvTrace"
if /i "%~1"=="self-contained" (set "MODE=true" & set "OUT=dist\EvTrace-self-contained")
echo Running the engine tests...
dotnet run --project tests\EvTrace.Tests -c Release || goto failed
echo Building EvTrace.exe...
dotnet publish src\EvTrace.App -c Release -r win-x64 --self-contained %MODE% -o "%OUT%" || goto failed
echo.
echo Done: %OUT%\EvTrace.exe
pause
exit /b 0
:failed
echo.
echo The build stopped. The messages above say why.
pause
exit /b 1
