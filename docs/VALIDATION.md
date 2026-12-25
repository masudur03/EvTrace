# What was tested

Built and tested on Linux with .NET SDK 10.0.116, on a virtual machine with 2 CPU cores and 8 GB of memory.

| Test | Result |
|---|---|
| **Windows Server, on GitHub's computers:** the engine and window tests | All passed: 92 engine tests, 89 window tests. They run again with every change. |
| **Real logs of that Windows computer:** Application, Security, System and Windows PowerShell | 20,600 events in four `.evtx` files. The number of events and every record ID match Windows' own `wevtutil`, every record was parsed, and the files did not change. |
| Engine tests (`tests/EvTrace.Tests`) | 92 passed |
| Real events: 278 public EVTX samples (EVTX-ATTACK-SAMPLES), converted to XML by a separate parser | 37,364 events; one file was an identical copy; the other 37,357 were indexed with no parse errors |
| Ten searches on those events, compared with a full scan | Identical results |
| Correlation on every 40th real event | 1,776 identifiers followed, no errors |
| Window tests (`tests/EvTrace.WindowsTests`) with the Windows .NET runtime under Wine | 89 passed |
| Real 0.6 index with a bookmark, opened by 0.7 twice | Evidence, events and search intact. The bookmark became one finding with its note. |
| 0.7 used by hand under Wine with the demo case | Menus, multi-select, findings, summary file, decoded command, chart drag, filters, field list, and Local time set to New York |
| Hayabusa 4.5.2 alerts matched to events: attack samples, clean server and clean Windows 10 | 78,723 alerts, all matched. Each stored match was compared again with the file, record number and event ID: none wrong. |
| Leads on 277 attack samples with Hayabusa | 178 had a strong lead, compared with 74 without it. Measured before the newest checks were added. 56 had only weaker leads. 43 had none. |
| Clean Windows Server with Hayabusa, 568 MB | 28,675 alerts became 30 leads, 7 strong, all false alarms. Scan about 65 s. |
| Clean Windows 10 with Hayabusa, 819 MB | 47,928 alerts became 34 leads, 12 strong, all false alarms. Scan about 110 s. |
| Official Windows ZIPs of Hayabusa 4.5.2 under Wine, standard and live-response | Set up, scan, retry after the program was deleted, update and removal. Both gave the same 55 alerts on six samples. |
| Leads on 278 public attack samples, each on its own | 94 had a strong lead (74 before the newest checks were added), 20 of them only because the Security log had been cleared. 11 had only weaker leads. 173 had none. |
| Leads on a clean Windows Server 2022 domain controller, 451,934 events | No strong leads, 3 weaker. 2.6 s |
| Leads on clean Windows 10 logs, 784,156 events | 6 strong leads, all false alarms: 2 accounts made by Windows Setup, 3 programs run from Temp or Downloads, and 1 scheduled task made by an installer. 9 weaker, one of them Dropbox's updater opening password memory. 7.8 s |
| Index upgraded by 0.7, opened by 0.8 | Evidence, search and findings intact |
| Cases and reports used by hand under Wine, started with `EvTrace.exe` | Sample case, findings, report saved as Word and web page, handover, case file opened as a new case, cases added, changed and deleted |
| Standard ZIP under Wine with no .NET installed | Window tests with the Hayabusa ZIP (66 passed), and the sample case by hand. A copy with a damaged runtime file says so. |
| A mock case worked by hand under Wine: 22 public attack recordings joined into one mock case, without Hayabusa | 12 strong leads, compared with 6 before four checks were added. The mock case is also where these gaps were found, so this is not an independent test. |
| The new design used by hand under Wine: the mock case and the sample case | Every page and window, sizes from 900 by 560 to 1530 by 900, Compact, Local time, shortcuts, notes, chart, filters. A script compared 1,145 buttons, names, tips and commands with the version before it: none missing apart from reworded labels. |
| Windows tools under another name | Found in 9 of the 278 attack samples. No new leads on the clean server and the clean Windows 10 logs. |
| Hayabusa 4.5.2 results for 277 attack samples | 2,126 results in the recommended format, all matched. 5,393 in the default JSON format, which names no log, also all matched. None pointed at a wrong event. |
| The Hayabusa page under Wine with the mock case | The command from the page, run with the official Hayabusa for Windows, gave 203 results. EvTrace took them by itself. |
| Process tree and Story compared: 9,340 real attack events and 452 from the clean server | Both named the same program every time, and every event without a tree got a reason. |
| Process tree for all 565 events of one public Sysmon log | 552 had a tree, 7 had one with a warning that the start was not recorded, and 6 name no process. |
| Speed on the clean server, 451,934 events | Trees: usually 0.02 s, 95% under 0.5 s, slowest 0.8 s. Trace story: usually 0.15 s, 95% under 0.5 s, slowest 1.5 s. |
| Window sizes, under Wine | Main window and event window inside the screen at 1024 by 768, 1366 by 768 and 2560 by 1440 at 100%, and at 1366 by 768 and 1920 by 1080 at 150%. Not tested: two monitors, or changing the scaling while EvTrace runs. |
| **Real Windows:** the freeze after a search, reported by a user of a build before the release | Found with a recording from that user's computer and repeated on GitHub's Windows computers, with a program that listens to the window as accessibility tools do. In the longest run, the old version froze in 25 of 48 searches, for up to 25.6 s. The new one was never held up for more than 0.2 s in 160 searches with the same program listening. |
| **Real Windows:** one public `.evtx` file, `PanacheSysmon_vs_AtomicRedTeam01.evtx`, opened by a user in the last test version | All 565 events were read, and the SHA-256 is that of the original. 9 leads were found. The Hayabusa command, run in Windows PowerShell, added 202 matches, as expected. Trace, the process tree, findings and the report worked. |
| Small ZIP: `EvTrace.exe` with the .NET 10 Desktop Runtime missing, under Wine | Microsoft's starter shows its own message, which was not tested. |
| The Word report opened in LibreOffice | Headings, lists and tables in place. Not yet opened in Microsoft Word. |
| 0.8.2 used by hand under Wine with the demo case and six attack samples | Every changed page, Hayabusa setup and scan, help after the program was deleted, notes and chart switches, event window, a 900 by 600 window in Compact |
| Tracing each lead, as the Leads page does for the selected one (0.8.2) | 451,934 events: usually 0.7 s, slowest 0.9 s. 784,156 events: usually 2.2 s, slowest 6.7 s. It runs in the background. |
| 0.8 Leads page used by hand under Wine with the demo case | Weaker leads, save, dismiss, show in Explorer, trace |
| 4688 parent links on a clean Windows Server 2022 domain controller, compared with Sysmon GUIDs recorded on the same computer | 3,787 process starts. 3,354 linked. 2,780 of those could be checked, and all 2,780 were right. 433 were left unlinked. |
| Trace on that server (measured on 0.6): 451,934 events, every 1,500th event | 302 stories. Half took under 0.7 s, 95% under 2.6 s, slowest 3.3 s. Half had 18 lines or fewer; the longest had 212. |
| Trace on 8,248 real attack events, every 25th event | 330 stories, no errors, slowest 0.13 s |
| Manual run of 0.5.0 under Wine with 29,674 real events | Import, search, preview, columns, values, timeline, process tree, related events, cancel |

The clean logs come from the public evtx-baseline project.

**Why 173 samples gave no lead.** From their names, most show one specific technique in a handful of events: bypassing User Account Control or misusing a Windows tool. Leads do not try to recognise these. The samples were also used to improve the checks, so 94 is not a fair estimate for logs that EvTrace has never seen. The checks for rare items and for several computers cannot be measured on single samples. They were tested only with made-up events and the demo case.

## Not tested

- **Very large and damaged `.evtx` files.** The largest file read on Windows had 15,378 events. Larger tests used converted XML.
- **Which program on the user's computer listened to the window.** The recording shows that one did, not which one. Real screen readers were not tested. They now get each table row as one line, and not cell by cell.
- **Antivirus.** Microsoft Defender quarantined `EvTrace.exe` of a test version as a Trojan on a user's computer. The same version later ran there, and on a virtual machine, without being stopped. The cause is not known. Each new version is a new, unsigned file, so this can happen again.
- **The antivirus help page** was tested only by deleting the program. The Defender menu names may differ between Windows versions.
- **Parts of Windows.** The windows were used on one computer and one virtual machine. Not checked: drag and drop from File Explorer, saved reports in Microsoft Word.
- **`EvTrace.exe` on many computers.** It starts on one user's computer. How SmartScreen treats it elsewhere is not known.
- `Build.cmd` and `Test-Windows.cmd` as double-clicked files. The tests and the packaging script that they use have run on Windows.

## Measured speed

Measured on 0.5.0.

Synthetic Sysmon-like events with about 24 fields each. Import times leave out reading the EVTX file, so real imports will be slower. Memory is the peak for the whole test, including event generation.

| | 10,000 | 100,000 | 1,000,000 |
|---|---|---|---|
| Import | 0.7 s | 6.0 s | 55.8 s |
| Index size | 11 MB | 112 MB | 1,101 MB |
| Peak memory | 254 MB | 557 MB | 678 MB |
| Open newest 10,000 | 43 ms | 108 ms | 49 ms |
| Rare keyword, all fields | 17 ms | 64 ms | 430 ms |
| Keyword in every event | 34 ms | 198 ms | 1,658 ms |
| Exact field value | 1 ms | 2 ms | 9 ms |
| Process GUID lookup | 3 ms | 3 ms | 3 ms |

To repeat: `dotnet run --project tests/EvTrace.Tests -c Release -- bench 1000000`

## Windows checklist

Use a copy of your evidence on your test VM.

- [ ] Drop `.evtx` files onto `Test-Windows.cmd`. It compares event counts and record IDs with Windows' own `wevtutil` and checks that the files did not change. All lines should say PASS.
- [ ] Start EvTrace and import the six-event mimikatz sample. Expect 6 events, and 2 for event ID 4624.
- [ ] Import a large Security log. The window stays usable, and Esc cancels.
- [ ] Import a file named like `Security[1].evtx`.
- [ ] Close and reopen. Evidence, findings and history are still there.
- [ ] Follow the first chapter of the user guide. Open the saved report in Microsoft Word.
- [ ] Save a case file, open it on another computer, and add the same logs.
- [ ] Drop your `.evtx` files and the Hayabusa results file for them together onto `Test-Windows.cmd`. Every alert should match an event.
- [ ] Open Leads on your own logs. Note any lead that is wrong or badly worded.
- [ ] In Explorer, compare a few rows of **Log data, as recorded** with the same events in Event Viewer.
- [ ] Drop a whole folder of logs onto the window.
- [ ] Switch to Local and check one time against Event Viewer.
- [ ] Trace an event from your own Security log. Check a few links by hand.
- [ ] Open the process tree of a 4688 event.
- [ ] Export CSV and JSON and open them.
- [ ] Try 150% display scaling, the smallest window size, and keyboard-only use.
- [ ] Run `Build.cmd` and start the EvTrace.exe it makes.
