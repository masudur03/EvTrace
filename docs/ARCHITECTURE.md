# Architecture

## Projects

| Project | Role | Runs on |
|---|---|---|
| EvTrace.Core | Event model, XML parser, correlation, process tracing, exports. No UI, no database, no Windows calls. | Any OS |
| EvTrace.Data | SQLite index, import, search, statistics | Any OS |
| EvTrace.Windows | Reads EVTX through the Windows Event Log API | Windows |
| EvTrace.App | WPF windows | Windows |
| tools/starter | Makes `EvTrace.exe` for the ready-made ZIP from Microsoft's standard .NET starter, as `dotnet publish` does. Only used where NuGet cannot be reached. | Any OS |

Investigation logic depends on two interfaces, `IEventSource` and `IEventStore`. That is why most of it can be tested without Windows.

## Main decisions

**.NET 10.** It is the long-term support release and is supported until 14 November 2028. .NET 11 is supported until the same date, so moving up would gain no support time.

**.NET inside the main download.** Windows only comes with the older .NET Framework. Nobody should have to install software in the middle of an incident, so the standard ZIP brings its own .NET. The price is a bigger download and the duty to follow .NET security updates.

**SQLite, using the copy in Windows.** Windows 10 and later include SQLite as `winsqlite3.dll`. EvTrace loads it from System32 only. This means no third-party binaries to ship, and no way to plant a fake DLL beside the program.

**Index once, search the index.** Each distinct field value is stored once, with a list of the events that contain it. Keyword search reads the distinct values, not every event.

**One import is one transaction.** A cancelled or failed import leaves nothing behind. A file is identified by its SHA-256, so the same file is indexed once. The import is refused if the file's size or modified time changes while it is being read.

**Nothing disappears.** The original XML is stored compressed and returned exactly. A record that cannot be parsed is kept as raw text and can be searched.

**Added fields.** EvTrace splits Sysmon's `Hashes` value into fields such as `Hashes/SHA256`. Names that start with `EvTrace/` are EvTrace's own notes, not evidence.

**Safe with hostile evidence.** DTDs and external entities are refused, and size and depth are limited. SQL values are bound as parameters. Custom columns use generated names in bindings.

## How correlation is limited

- **Process GUID:** same host, Sysmon only.
- **Logon ID:** same host, from the matching 4624 to the next reuse or recorded restart. Without a 4624, 12 hours either side and marked Candidate. Built-in sessions are never linked.
- **Process ID:** same host, from the creation record to exit or reuse. Without one, 10 minutes either side.
- **User, address, hash, path, registry:** all hosts, always Candidate.
- Host names must match exactly. `PC1` and `PC1.corp.local` are treated as different hosts.
- The same record imported from two files is shown once, with a copy count.

## How Trace builds a story

1. **Process.** Sysmon GUIDs give the parents, children and their activity. Without Sysmon, 4688 records are joined by process ID. The parent must have started earlier, not have ended, be in the same Windows session since the last restart, and have the name the child reported. If any check fails, there is no link and the reason is shown.
2. **Logon session.** The logon ID is followed from its 4624 record until logoff, reuse or restart. Routine events are counted, not listed.
3. **Leads.** Failed logons in the hour before from the same address or account, and services that run a program in the story.
4. **Time only.** Services, tasks, account changes, cleared logs and Defender alerts within 5 minutes.
5. **Gaps.** What this computer's logs do not contain.

A process start recorded by both Sysmon and Windows is shown once.

## How leads work

`LeadEngine` reads a few fields of the relevant event types in bulk (`IEventStore.Facts`) and never opens every event.

Each reason is a **sign** with a weight from 0 to 3. Signs about the same thing on the same computer form one lead. For a program in an unusual folder, "the same thing" is the file path, so a service, a startup entry and the program they run become one lead. A lead is strong from a total of 2. The total only sets the order. It is not a probability, so it is never shown.

A lead's identity is its subject plus the kinds of sign it has. That is what a dismissal stores. More of the same keeps it dismissed; a new kind of sign brings it back.

The checks run on their own database connection, so searching keeps working.

## Hayabusa

Hayabusa is a separate program that the user downloads and runs. EvTrace does not include, link to, download, unpack, start or change it. It writes a command and reads a file.

- **Command.** One line for each folder with logs, for PowerShell. Paths are in single quotes, with quotes inside them doubled, so nothing in a folder name can run. The first line goes to Hayabusa's own folder, because the live-response package finds its rules only from there. EvTrace looks for the program by its file name and does not open it.
- **Results.** The file gets a new name each time. EvTrace looks for it every two seconds and reads it once Hayabusa has closed it. It also reads any `.json` or `.jsonl` file that you open or drop, including one made with Hayabusa's default settings, which does not say which log a result came from.
- **Matching.** An alert must agree with an event on record number, event ID and time. If it names a log, only logs with that path or name are tried. If it names none, all logs are. Results that match nothing are counted and not shown.

Early test versions unpacked Hayabusa and ran it without a window. Microsoft Defender quarantined `EvTrace.exe` as a Trojan just after a user added the Hayabusa ZIP. The cause was never confirmed, but malware behaves the same way. EvTrace therefore starts no other program, apart from opening the download page and the guide when you ask for them.

- **Matching.** An alert must agree on file, record number, event ID and time. Alerts that match no event are counted and reported, never guessed.
- **Leads.** An alert on an event that already belongs to a lead joins it. The rest become one lead for each computer and rule, named after the most serious rule and then the rarest.

## Findings

A finding stores its title, status and note, plus a short copy of each linked event: file SHA-256, position, record ID, time and sentence. It therefore survives removing the evidence, and reconnects when the same file is imported again. Status is always set by the person. EvTrace never confirms anything itself.

The list of accounts, computers, addresses, files and services comes from confirmed and suspected findings only.

Explorer reads the recorded fields when a row is shown and prints them as `Name: value`. It changes nothing except that line breaks become spaces and long lines are cut. The optional sentence column is generated the same way. It is stored only inside findings, and the CSV and JSON exports label it `EvTraceSentence`.

## Cases

Each case is a folder with its own `index.db`. The first one stays in the data folder itself, where earlier versions kept it. Others are under `cases`. Hayabusa and the settings are shared. Changing case opens a new window on the other index and closes the old one. An empty, unnamed case is deleted when you leave it.

## Reports and case files

`Report` turns findings into a list of parts: headings, paragraphs, lists and tables. The preview, the web page, the Word file and the plain text are all drawn from that list, so they cannot disagree. The Word file is written directly, without a library.

Log text is untrusted, so it is escaped, and characters that hide or reorder text are written as codes such as `[U+202E]`. The web page has no scripts, links or outside parts, and tells the browser to refuse them. Repeated events are folded, and a long finding keeps its first events and its last one. Whatever is left out is counted.

A case file (`.evcase`) is JSON with findings, notes, dismissed leads and log hashes. It is checked in full before anything is used, and it always opens as a new case. Findings point to a log's SHA-256 and a position in it, so they connect when the same file is added.

## Next milestones

1. **1.0:** confirm `.evtx` reading on Windows, and fix what outside testers find.
2. **1.1:** guided log collection.
3. **Later:** code signing, logon map, "known good" list, checks written by the user.
