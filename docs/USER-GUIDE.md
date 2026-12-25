# EvTrace user guide

EvTrace helps you work out what happened on Windows computers from their event logs. This guide first walks through the sample case, then explains each part.

## 1. The sample case, in ten minutes

The sample case is made up and holds no real malware. Three computers belong to a company called LAB. Something happened on PC-7.

**Start.** Open EvTrace and click **Try the sample case**.

![The first screen, with buttons to add files, try the sample case and read the guide](images/start.png)

**Pick a lead.** The Leads page opens. Click the first one, **New service UpdaterSvc runs from a Temp folder**. On the right you see why it is listed, how it could be innocent, what to check next, and what happened around it.

![The Leads page](images/leads.png)

**Trace it.** Click **Trace**. Read from top to bottom:

- Someone failed to log on as bob 14 times from 10.0.0.5, then succeeded.
- Word opened invoice.docm, and Word started a hidden PowerShell.
- PowerShell connected to bad-site.example and created update.exe.
- update.exe set itself to start again, then opened lsass.exe, where Windows keeps logon secrets.

The gray text on each line says why the event is there. The label on the right says how strong the link is.

![The Trace page](images/trace.png)

**Check the original.** Double-click any line. You see the fields exactly as they were recorded. Decide from these, not from EvTrace's sentence.

![An event with its original fields](images/event.png)

**Save what you found.** Go back to **Leads** and click **Add to findings** on the first two leads. For each one, choose **Suspected**, **Confirmed** or **Ruled out**, and write a short note. You can change your mind later with one click on the **Findings** page.

![The Findings page](images/findings.png)

**Write the report.** On **Findings**, click **Report or handover**. Click **Fill in from findings**, change the text to your own words, add next steps, and save it as Word.

![The report window with a live preview](images/report.png)

## 2. Use your own logs

Windows keeps its logs in `C:\Windows\System32\winevt\Logs`. That folder needs administrator rights, so copy the files to another folder first and work on the copies. These are the most useful ones:

| File | What it tells you |
|---|---|
| `Security.evtx` | Logons, failed logons, account changes, and programs if process auditing is on |
| `System.evtx` | New services, restarts, cleared logs |
| `Microsoft-Windows-Sysmon%4Operational.evtx` | Programs, connections, files and registry changes. Only there if Sysmon was installed |
| `Microsoft-Windows-PowerShell%4Operational.evtx` | PowerShell scripts that ran |
| `Microsoft-Windows-Windows Defender%4Operational.evtx` | What Defender found, and whether it was turned off |

Follow your company's rules for collecting evidence. Drop the copies, or a whole folder, onto EvTrace. You can mix logs from several computers in one case.

You do not need Sysmon. Without it you see fewer programs and connections, and EvTrace tells you what is missing.

## 3. Cases

Each case is separate, with its own logs and findings. Use the **Cases** button at the top left to start, open or delete one, and click the name beside it to rename the case. Deleting a case removes EvTrace's copy only. Your log files are never touched.

## 4. Leads

A lead is a place to start. **It is not proof of an attack**, and an empty list does not mean that the computers are safe.

EvTrace looks for password guessing, suspicious program starts, things set to start again, account changes, covering tracks, and one account spreading to several computers. It also looks for five steps that many break-ins share: reading the memory where Windows keeps passwords, hiding a connection inside another, replacing a login screen program, running a Windows tool under another name, and copying programs to another computer through an administrator share. It also lists what Windows Defender reported, and what is rare in your logs.

- **Weaker leads** have a single, common sign. They are hidden until you click **Show weaker leads**.
- **The yellow line** under the list says what could not be checked, and why.
- **Dismiss** hides a lead. You can bring it back, and it returns by itself if it gains a new kind of sign.

### Add Hayabusa (optional)

Hayabusa is a separate free tool from Yamato Security with thousands of rules for known attacks. You run it, and EvTrace reads its results. Click **Scan with Hayabusa** on the Leads page. It shows three steps:

![The page with the three steps and the command](images/hayabusa.png)

1. **Get Hayabusa.** Download the ZIP that ends in `win-x64-live-response.zip`, right-click it and choose **Extract All**. You only do this once. If the folder is in Downloads, EvTrace finds it and completes the command.
2. **Run the command.** Click **Copy the command**, open PowerShell, paste it and press Enter. It scans the folders that your logs came from. If they came from several folders, there is one line for each.
3. **Add the results.** EvTrace takes them by itself when Hayabusa is done. You can also open the `.json` or `.jsonl` file, or drop it on the window.

The results then appear in the same list, with a purple label. To take them out again, click **Remove Hayabusa results** below the leads.

**On another computer or a VM.** The page has a command for that too. Bring back `results.jsonl`, or keep it beside the logs and drop that folder on EvTrace.

**If antivirus blocks Hayabusa.** This can happen, because its rules contain pieces of real attacks. Compare the SHA-256 of the ZIP with the download page before you allow it, ask your security team on a work computer, or scan in a VM. Never turn antivirus off for it.

## 5. Explorer

Explorer lists the original log. The widest column shows the recorded data with its field names.

![The Explorer page](images/explorer.png)

- **The search box** at the top looks in every field, or only in the field you choose beside it.
- **The filters** under it narrow the list by event ID, computer, log file and time. **Hide filters** makes room for more events.
- **To see one log file,** choose it under **File**, or double-click it on the Evidence page. Leads and Trace still use every file.
- **Show EvTrace notes** adds a short sentence beside each event. It is EvTrace's wording, not part of the log.
- **Show chart** adds a timeline. Drag across it to choose a time range.
- Right-click an event and choose **Show everything about** a user, address, computer or file to follow it across all computers.
- Double-click an event to see every field and the original XML. Hidden PowerShell commands are decoded for reading. EvTrace never runs them.

## 6. Trace

Trace answers two questions about any event: what led to it, and what came next?

| Label | What it means |
|---|---|
| Strong | The same unique ID, or the same logon session |
| Probable | The same process ID at that time |
| Lead | They share an address, account or file name |
| Time only | They were only close in time |

You can tell the labels apart without color: strong is solid silver, probable is solid gray, lead is an outline, and time only is plain text. The event you started from is red.

A link does not prove that one event caused the other. Read **Not recorded** on the right too. It lists what the logs could not show.

### Process tree

The second tab shows which program started which. It is always for the event that you traced. Click a program, then use the buttons at the top to open its event, trace from it or add it to findings.

![The process tree of a program from a Temp folder](images/tree.png)

It needs events that record a program starting: Sysmon event 1, or Security event 4688, which Windows does not record unless someone turned it on. When there is no tree, the page says which of these is the reason:

| What it says | What it means |
|---|---|
| A process tree cannot be made from these logs | This computer's logs have no program starts at all. Add its Security or Sysmon log if you have it. |
| No process tree for this event | Other events have a tree, but this one does not name a program that EvTrace can follow. |
| The start of a program was not recorded | The program is shown with what it started. What started it is not known. |

Trees from Security event 4688 are probable, not certain, because Windows reuses process IDs.

## 7. Report and handover

**Full report** is for the people who need to know what happened. It has your summary, a timeline, each finding with its sources, what the logs cannot show, and the SHA-256 of every log file. The web page version prints to PDF from any browser.

**Shift handover** is for the next person. It has where things stand, what to do next, and which leads are left.

![The handover window](images/handover.png)

To pass on the whole case, click **Save case file** and send it with the logs. The case file holds your findings and notes, but **not the logs**. The next person drops the case file onto EvTrace, then adds the same logs, and every finding connects to its events again.

Reports and case files contain names, addresses and file paths from the case. Protect them like the logs.

## 8. Your data

- EvTrace keeps a full copy of every event that you add, in `%LOCALAPPDATA%\EvTrace`. Protect it like the evidence.
- To keep it beside the program, for example on a USB drive, create a folder named `EvTraceData` next to `EvTrace.exe` before you start.
- EvTrace makes no network connections. Two buttons open a page in your browser, and only when you click them: the Hayabusa download, and the .NET download in the small version.

## 9. Keyboard

| Keys | What they do |
|---|---|
| Ctrl+O | Add files |
| Ctrl+F | Search |
| Ctrl+R | Clear the search and filters |
| Enter | Open the selected event |
| Ctrl+T | Trace the selected event or lead |
| Ctrl+D | Add to findings |
| Ctrl+E | Export the list as CSV |
| F1 | This guide |
| Esc | Cancel what is running |

## 10. When something goes wrong

- **"EvTrace needs the .NET 10 Desktop Runtime".** You have the small download. Get the standard ZIP, which has .NET inside, or install the **Desktop Runtime**, x64, from the page that opens.
- **"Some files are missing or damaged".** Extract the ZIP again to a new folder. If it comes back, antivirus may have removed a file.
- **"Windows protected your PC".** EvTrace is not code-signed yet. Check the ZIP's SHA-256 against the download page first.
- **"The app folder is missing".** Extract the whole ZIP, and do not start EvTrace from inside it.
- **A log will not open.** Copy it out of the Windows folder first. If a copy fails too, open Settings, then Diagnostics, for the reason.
- **EvTrace is already open.** Only one copy can use the same data folder.
