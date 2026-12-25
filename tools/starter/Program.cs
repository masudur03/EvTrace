// Makes the programs that start EvTrace, from Microsoft's standard .NET starter (apphost.exe). It does what "dotnet publish" does:
// writes the name of the program into the starter and copies the icon and version details. Nothing else in it changes.
// Usage: starter APPHOST.EXE APP_FOLDER   writes EvTrace.exe beside the app folder and EvTrace.WindowsTests.exe inside it.
using Microsoft.NET.HostModel.AppHost;

string host = args[0], app = Path.GetFullPath(args[1]);
HostWriter.CreateAppHost(host, Path.Combine(app, "..", "EvTrace.exe"), @"app\EvTrace.dll", windowsGraphicalUserInterface: true, assemblyToCopyResourcesFrom: Path.Combine(app, "EvTrace.dll"));
HostWriter.CreateAppHost(host, Path.Combine(app, "EvTrace.WindowsTests.exe"), "EvTrace.WindowsTests.dll", assemblyToCopyResourcesFrom: Path.Combine(app, "EvTrace.WindowsTests.dll"));
