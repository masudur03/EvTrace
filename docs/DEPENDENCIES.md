# Dependencies

EvTrace uses no NuGet packages and ships no third-party libraries other than Microsoft's .NET runtime. Two fonts are built in, so that EvTrace looks the same on every computer. `EvTrace.exe` in the ready-made ZIP is Microsoft's standard .NET starter (`apphost.exe` 10.0.16) with the name, icon and version of EvTrace written into it, as `dotnet publish` does. The original was taken from the `dotnet-sdk` 10.0.405 package on conda-forge, and its SHA-256 is listed in the catalog that Microsoft signed for it.

| Component | Source | License |
|---|---|---|
| .NET 10 and WPF | Inside the standard ZIP, in the `app` folder. Installed separately for the small ZIP. | MIT, see `licenses/dotnet-LICENSE.txt` and `licenses/dotnet-ThirdPartyNotices.txt` |
| System.Diagnostics.EventLog | Part of the .NET Desktop Runtime | MIT |
| SQLite | `winsqlite3.dll`, part of Windows 10 and later | Public domain |
| Chakra Petch, the font of the windows | Inside `EvTrace.dll`, from the Google Fonts repository | SIL Open Font License 1.1, see `licenses/OFL-ChakraPetch.txt` |
| IBM Plex Mono, the font of the log | Inside `EvTrace.dll`, from the Google Fonts repository | SIL Open Font License 1.1, see `licenses/OFL-IBMPlexMono.txt` |

The .NET files in the ready-made ZIP are version 10.0.16, taken from Microsoft's official PowerShell 7.6.11 ZIP by `tools/standalone.py`, which checks Microsoft's signature on every file. Builds on GitHub use `dotnet publish` instead.

Windows Update does not update the .NET inside the standard ZIP. A new EvTrace version is needed for that, so releases should follow .NET security updates.

## Optional, not included

| Tool | Source | License |
|---|---|---|
| Hayabusa 4 or later | Downloaded by the user from <https://github.com/Yamato-Security/hayabusa/releases> | Reciprocal Public License 1.5 (RPL-1.5), as of version 4.5.2. Its rules use the Detection Rule License 1.1. |

You run it yourself, and EvTrace reads its results file. The Detection Rule License asks for the rule author to be named wherever a match is reported, so EvTrace shows the author with each rule and puts it in the note of a saved finding. Read both licenses before you use Hayabusa in a commercial product or service.

`tests/EvTrace.Tests/Fixtures/sysmon-10.xml` is synthetic. The public EVTX samples used for testing are not included.
