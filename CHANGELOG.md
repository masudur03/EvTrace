# 1.0.0 (25 December 2026)

The first version meant for everyone.

**Start anywhere**

- **Nothing to install.** Extract the ZIP and double-click `EvTrace.exe`, also from a USB drive. A smaller ZIP is for computers that already have the .NET 10 Desktop Runtime.
- **A sample case and a user guide** (F1) show how it works in about ten minutes.
- **Separate cases,** each with its own logs and findings. Cases from earlier versions open as before.
- **A new design,** in black, silver and red. Every window fits the screen that it opens on, at any scaling.

**Find the story**

- **More checks in Leads:** password theft from memory, Remote Desktop hidden in a tunnel, replaced login-screen programs, Windows tools under another name, and programs copied to another computer.
- **Trace and the process tree always follow the same event.** When there is no tree, the page says why. Trace is about four times faster on large logs.
- **Explorer** has a large search box and filters for event ID, computer, log file and time.
- **Hayabusa, if you want it.** EvTrace writes the command, you run it, and the matches join the leads by themselves. EvTrace never starts Hayabusa.

**Finish the case**

- **Full report** as Word or as a web page: your summary, a timeline, every finding with its sources, what the logs cannot show, and file hashes.
- **Shift handover and case files** let a colleague carry on where you stopped. Logs are not inside.

**Know what it did**

- **Settings, Diagnostics** lists what EvTrace did, what it could not read, and any moment in which the window did not respond. It stays on your computer.

Known limits: EvTrace is not code-signed, so Windows may warn you and antivirus may object. If it does, please report the name of the detection. EvTrace does not collect logs. [What was tested](docs/VALIDATION.md) lists what has not been checked.

# 0.8.2 preview (23 December 2026)

A cleaner layout. The checks and the index are the same as in 0.8.1.

- **Explorer shows the original log first.** The widest column is now the recorded data with its field names. EvTrace's sentences are off until you click **Show EvTrace notes**.
- **The event window opens on the original fields.** EvTrace's sentence moved below them and follows the same switch. Decoded PowerShell commands are always shown.
- **Hayabusa setup is centered and shows one step at a time.** It notices the ZIP in your Downloads folder when you come back from the browser. The antivirus help uses the same layout.
- **Leads:** smaller cards, short computer names, action buttons at the top, and **What happened around it** for the selected lead. What could not be checked is folded into one line.
- **Trace:** one compact line for each event, with the event ID. The day is shown only when it differs.
- **Findings:** a preview of exactly what **Copy summary** copies. The named accounts, computers and files are in the second tab.
- **Evidence:** a drop area under the file list.
- Page titles, descriptions and buttons share one row. Messages appear only when there is something to say. The chart is hidden until you ask for it.
- An index made by 0.8.1 opens as it is.

Known limits: `.evtx` reading is still not confirmed on Windows. On a very large case, **What happened around it** can take a few seconds to appear.

# 0.8.1 preview (23 December 2026)

- **Optional Hayabusa add-on.** Drop its ZIP onto EvTrace, then click Scan. Alerts are matched to the exact events and join the Leads page.
- Thousands of alerts become a short list: one lead for each rule and computer, and low-level matches together in one.
- When EvTrace and a high-level rule point at the same event, the lead moves up.
- Filter leads by source: All, EvTrace or Hayabusa.
- EvTrace finds the ZIP in your Downloads folder, explains a wrong download, and says when the rules are old.
- Help for when antivirus blocks it: check the SHA-256, a message for your security team, and steps for allowing one file.
- `Test-Windows.cmd` also accepts the Hayabusa ZIP together with your logs and checks every match.
- An index made by 0.8.0 opens as it is.

Known limits: `.evtx` reading is still not confirmed on Windows. The antivirus steps use Microsoft Defender's wording and have not been checked against a real detection. A progress percentage is not shown during a scan.

# 0.8.0 preview (23 December 2026)

- **Leads page.** Runs by itself after you add logs and lists places to start, strongest first.
- Six patterns: password guessing, suspicious program starts, things set to start again, account changes, covering tracks, and spreading between computers. Also Defender reports, and what is rare or new in these logs.
- Several signs about the same program become one lead. Repeats are grouped.
- Each lead says why it is listed, how it could be innocent, what to check next, and shows the events behind it.
- Trace, open, show in Explorer, add to findings, or dismiss. Dismissed leads are remembered and can be brought back.
- **Not checked** lists what the logs could not show, and where.
- **Fixed:** tracing a service installation found nothing if its program had started more than 10 seconds before. It now looks an hour back for the same file.
- The demo case has more events, so that rare items can be compared.
- An index made by 0.7 opens as it is.

Known limits: `.evtx` reading is still not confirmed on Windows. Leads do not cover specific attack techniques. Logs from a PC1 and a PC1.corp.local count as two computers when judging what is rare.

# 0.7.0 preview (23 December 2026)

- **Findings replace bookmarks.** Save one or many events as confirmed, suspected or ruled out, with a note. Your bookmarks become suspected findings and keep their notes.
- **Copy or save a summary** of the findings, with evidence references, file hashes and what the logs cannot show.
- **Show everything about** a user, computer, address, program or file, across all imported computers.
- **Extra column, "What happened, by EvTrace".** The original log columns are still there.
- **Double-click goes straight to the original fields.** The Overview tab and Explorer's right-hand panel are gone.
- **Encoded PowerShell commands are decoded** for reading and never run.
- UTC or Local time, whole-folder import, a Columns menu, and drag on the chart to choose a time range.
- Six pages instead of ten, and a new look.
- A third demo file, with two more computers.
- An index made by 0.6 is upgraded when you open it. 0.6 can still open it and shows your old bookmarks, but not the findings.

Known limits: `.evtx` reading is still not confirmed on Windows. `PC1` and `PC1.corp.local` count as two computers. A finding keeps a short description of each event, but needs the evidence imported to open the original.

# 0.6.0 preview (23 December 2026)

- **Trace.** Pick any event to see what led to it and what came next, in one list. It works with ordinary Windows logs and adds network, file and registry activity when Sysmon is present.
- Every line says why it is there and how strong the link is. Weak, time-only matches are folded away.
- **Not recorded** lists missing logs, cleared logs and logs that start too late.
- Process trees now work without Sysmon, using Windows process auditing (4688).
- The window fits small screens. The Processes page explains itself when an event has no tree.
- Two demo files in `samples`.
- An index made by 0.5.0 opens as it is.

Known limits: a computer named `PC1` in one log and `PC1.corp.local` in another is treated as two computers. Trace follows one computer at a time, except for Kerberos logons. Scheduled tasks are not yet matched to the programs they start.

# 0.5.0 preview (23 December 2026)

First native C#/.NET version.

- New persistent index. Search, statistics, timeline and correlation cover all imported evidence.
- Related events across files and hosts, each with a strength label, scope and reason.
- Process tree with all descendants (up to 6 levels and 300 processes), not only direct children.
- SHA-256 for each file, and a check for later changes.
- Bookmarks, notes, history and layout are kept between sessions.
- Host filter, and Event Viewer XML import.
- Fixes every confirmed bug of 0.4.1, the PowerShell version.

Known limits: reading EVTX files is not yet tested on Windows. Times are typed, not picked. Sorting a column sorts only the listed events. See `docs/VALIDATION.md`.
