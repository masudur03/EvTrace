# EvTrace

**Turn Windows event logs into an explained, shareable case.**

EvTrace is a free, offline tool for incident handlers. Drop in a pile of `.evtx` files, and it helps you decide where to start, see what led to an event and what came next, record what you concluded, and write the report.

[**Download**](../../releases) | [User guide](docs/USER-GUIDE.md) | [What was tested](docs/VALIDATION.md) | [Report a problem](../../issues/new/choose)

![EvTrace: searching the log, adding Hayabusa results, tracing a lead, opening its process tree and finishing with a report](docs/images/EvTrace-demo.gif)

> [!NOTE]
> Check important results against the original log, which is always one double-click away. [What was tested](docs/VALIDATION.md) lists what has been checked and what has not.

## What it does for you

| Your question | Where EvTrace answers it |
|---|---|
| Where do I start? | **Leads** lists the events worth looking at first. Each one says why it is listed, how it could be innocent, and what to check next. |
| What led to this, and what came next? | **Trace** follows any event through logon sessions, programs, files and connections. Every link says how sure it is. |
| Which program started which? | **Process tree** shows the chain, from Sysmon event 1 or Security event 4688. When there is no tree, it says why. |
| What does the log really say? | **Explorer** shows the original record, with search, filters and a timeline. EvTrace's own notes are off until you turn them on. |
| What do I tell the others? | **Findings** become a Word or web report, or a case file for the next shift. |

| Process tree | Report |
|---|---|
| [![The process tree: explorer.exe, Word, PowerShell and update.exe](docs/images/tree.png)](docs/images/tree.png) | [![The report window with a live preview](docs/images/report.png)](docs/images/report.png) |

The [user guide](docs/USER-GUIDE.md) shows every page. The recording uses public attack samples, and the pictures use a made-up case.

## Quick start

You need 64-bit Windows 10 or 11, or Windows Server 2019 or later. There is nothing to install, and you do not need administrator rights.

1. Download the ZIP from [Releases](../../releases) and extract **all** of it to a new folder.
2. Double-click `EvTrace.exe`.
3. Click **Try the sample case**. The [user guide](docs/USER-GUIDE.md) walks you through it in about ten minutes.

To use your own logs, copy them out of `C:\Windows\System32\winevt\Logs` first, then drop the copies or a whole folder onto the window.

<details>
<summary><b>Windows shows "Windows protected your PC", or antivirus objects</b></summary>

EvTrace is not code-signed yet, so Windows does not know who made it. Before you run it, compare the SHA-256 of your ZIP with the one on the release page:

```powershell
Get-FileHash .\EvTrace-*.zip
```

If they match, you can choose **More info**, then **Run anyway**. On a work computer, ask your security team first. If antivirus blocks EvTrace, please [tell us](../../issues/new/choose) the name of the detection. Do not turn antivirus off.

</details>

<details>
<summary><b>Which ZIP do I need?</b></summary>

| File | For whom |
|---|---|
| `EvTrace-<version>.zip` | Almost everyone. It brings its own .NET. |
| `EvTrace-<version>-small.zip` | Computers that already have the [.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/10.0). |

</details>

## What Leads looks for

- Password guessing, and one account spreading to several computers
- Suspicious program starts, such as Word starting PowerShell or an encoded command
- Services, tasks and other things set to start again
- New accounts, changed groups and cleared logs
- Password theft from memory, hidden connections, replaced login-screen programs, and Windows tools under another name
- What Windows Defender reported, and what is rare in your logs

A lead is a place to start, **not proof of an attack**. An empty list does not mean that the computers are safe.

**Want more coverage?** EvTrace can read the results of [Hayabusa](https://github.com/Yamato-Security/hayabusa), a separate free tool with thousands of detection rules. EvTrace writes the command, you run it, and the matches appear beside the leads. This is optional.

## What it needs from your logs

EvTrace can only explain what Windows recorded. It works without Sysmon, but these logs help the most:

| Log | What it adds |
|---|---|
| Security | Logons and account changes, and programs if process auditing (4688) is on |
| System | New services, restarts and cleared logs |
| Sysmon | Programs, connections, files and registry changes, with the surest links |
| PowerShell/Operational | Scripts that ran |

When something was not recorded, EvTrace says so, so that silence is not read as "nothing happened".

## Your evidence stays yours

- **Offline.** EvTrace makes no network connections.
- **Read-only.** Log files are never changed. Each one is identified by its SHA-256.
- **Nothing in a log is ever run.** Hidden PowerShell commands are decoded for reading only.
- **The copy is yours to protect.** EvTrace keeps an index with every imported event, so treat it as sensitively as the logs.

## What it is not

- Not a SIEM or EDR. It does not watch computers live.
- Not a collector. You bring the logs.
- Not a verdict. You decide what is confirmed.

## Build it yourself

You need Windows and the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0). Double-click `Build.cmd`, which runs the tests and makes `dist\EvTrace\EvTrace.exe`. EvTrace uses no NuGet packages. [How it works inside](docs/ARCHITECTURE.md) explains the design, and the [changelog](CHANGELOG.md) lists what is new.

## Help out

You do not have to be a programmer. Try EvTrace on logs from a test computer and [say what was wrong, slow or confusing](CONTRIBUTING.md). Please never attach logs from a real incident. Report security problems [privately](SECURITY.md).

## Development and AI assistance

EvTrace is a personal cybersecurity project developed with AI-assisted programming, using ChatGPT and Claude.

As a cybersecurity student focused on security operations and digital forensics, I defined the project requirements, designed the investigative workflow, guided feature development, and performed hands-on testing and validation.

AI tools wrote most of the code and documentation, and helped with debugging and interface design. AI-written code can contain mistakes, so [what was tested](docs/VALIDATION.md), and what was not, is listed openly. Reviews and corrections are welcome.

The project is an ongoing learning experience focused on applying DFIR knowledge to practical security tooling.

## License

[GPL-3.0-only](LICENSE), without any warranty. EvTrace includes .NET and two open fonts, listed in [Dependencies](docs/DEPENDENCIES.md). Hayabusa is made by Yamato Security and is not included.
