using System.Globalization;
using System.Text.RegularExpressions;

namespace EvTrace.Core;

/// <summary>Four steps that many break-ins share and that the general checks miss: stealing passwords, hiding a connection, opening the login screen, and copying programs to other computers.</summary>
public sealed partial class LeadEngine
{
    void Techniques() { Secrets(); Tunnels(); LoginScreen(); Renamed(); Copies(); }

    // ---- Windows tools under another name ----

    /// <summary>How a tool names itself inside its own file, and what its file name normally starts with. Renaming the file does not change the inside.</summary>
    static readonly (string Original, string Description, string Starts, string Name)[] Tools =
    [
        ("cmd.exe", "Windows Command Processor", "cmd", "the command prompt"), ("powershell.exe", "Windows PowerShell", "powershell", "PowerShell"), ("pwsh.dll", "", "pwsh", "PowerShell"),
        ("rundll32.exe", "Windows host process (Rundll32)", "rundll32", "rundll32"), ("regsvr32.exe", "Microsoft(C) Register Server", "regsvr32", "regsvr32"), ("mshta.exe", "Microsoft (R) HTML Application host", "mshta", "mshta"),
        ("wscript.exe", "Microsoft ® Windows Based Script Host", "wscript", "the Windows script host"), ("cscript.exe", "Microsoft ® Console Based Script Host", "cscript", "the Windows script host"),
        ("certutil.exe", "CertUtil.exe", "certutil", "certutil"), ("bitsadmin.exe", "BITS administration utility", "bitsadmin", "bitsadmin"), ("wmic.exe", "WMI Commandline Utility", "wmic", "wmic"),
        ("psexec.c", "Execute processes remotely", "psexec", "PsExec"), ("psexesvc.exe", "PsExec Service", "psexesvc", "the PsExec service"), ("procdump", "Sysinternals process dump utility", "procdump", "ProcDump"),
        ("plink", "Command-line SSH, Telnet, and Rlogin client", "plink", "plink, a tunnel tool"),
    ];

    void Renamed()
    {
        foreach (var s in _starts)
        {
            if (s.Original.Length < 2 && s.Description.Length < 2) continue;
            var k = Tools.FirstOrDefault(k => s.Original.Length > 1 ? s.Original.Equals(k.Original, StringComparison.OrdinalIgnoreCase) : k.Description.Length > 0 && s.Description.Equals(k.Description, StringComparison.OrdinalIgnoreCase));
            if (k.Name is null || s.Exe.StartsWith(k.Starts, StringComparison.OrdinalIgnoreCase)) continue;
            bool login = LoginTools.Contains(s.Exe); string says = s.Original.Length > 1 ? $"original name {s.Original}" : s.Description;
            var d = login ? For(LeadKind.Persistence, s.F.Computer, "login screen") : For(LeadKind.Program, s.F.Computer, "file " + s.Path); d.Event(s.F);
            d.Add("renamed " + s.Exe.ToLowerInvariant(), 3, $"{s.Exe} is really {k.Name}. The log describes the file as: {says}");
            d.Name(login ? 9 : 7, login ? $"{s.Exe} was replaced with {k.Name}" : $"{s.Exe} is {k.Name} under another name", $"{s.F.Computer}. {Cut(login ? $"{s.Path} started by {s.Parent}" : s.Command.Length > 0 ? s.Command : s.Path, 90)}", login ? "Accessibility products can replace these programs, but that is rare." : "Some software ships its own renamed copy of a Windows tool.", s.F, login ? "Who can reach this login screen, also by Remote Desktop" : $"What started {s.Exe}", $"What {s.Exe} did next", $"Where the file {s.Exe} came from");
        }
    }

    // ---- passwords ----

    static readonly Regex SecretTool = new(@"^(mimikatz|mimilib|mimidrv|kiwi|pypykatz|lazagne|gsecdump|pwdump\d*|secretsdump|safetykatz|sharpdump|nanodump|dumpert|handlekatz|wce)\b", Safe);
    static readonly Regex SecretCommand = new(@"sekurlsa|lsadump|invoke-mimikatz|procdump.*lsass|comsvcs(\.dll)?[,\s].*(minidump|#\+?24)|reg(\.exe)?[""']?\s+save\s+[""']?(hklm|hkey_local_machine)\\(sam|security|system)|ntdsutil.*(ifm|ac\S*\s+i\S*\s+ntds)|ntds\.dit", Safe);
    static readonly Regex SecretFile = new(@"\\lsass[^\\]*\.(dmp|mdmp)$", Safe);
    /// <summary>Command tools that have no ordinary reason to read this memory.</summary>
    static readonly HashSet<string> NoReason = new(StringComparer.OrdinalIgnoreCase) { "powershell.exe", "pwsh.exe", "rundll32.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe" };

    static bool Installed(string path) => path.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase) || path.StartsWith(@"C:\Program Files", StringComparison.OrdinalIgnoreCase) || path.StartsWith(@"C:\ProgramData\Microsoft\", StringComparison.OrdinalIgnoreCase);
    static long Hex(string s) => s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && long.TryParse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long v) ? v : 0;

    void Secrets()
    {
        void Add(Fact f, string code, int weight, string text, int rank, string title, string summary)
        {
            var d = For(LeadKind.Secrets, f.Computer, "secrets"); d.Event(f); d.Add(code, weight, text);
            d.Name(rank, title, $"{f.Computer}. {summary}", "Security products and support staff sometimes read this memory to find a fault.", f, "Which accounts were logged on to this computer", "Where those accounts were used afterwards", "Whether the tool and its files are still there");
        }
        // lsass.exe holds the secrets of everyone who is logged on. Only opening it with the right to read memory (0x10) counts.
        foreach (var f in store.Facts(Sys, [10], ["TargetImage", "SourceImage", "GrantedAccess"], _cancel))
        {
            if (!f.Values[0].EndsWith(@"\lsass.exe", StringComparison.OrdinalIgnoreCase)) continue; string path = Clean(f.Values[1]), exe = File(path); long access = Hex(f.Values[2]); if ((access & 0x10) == 0) continue;
            bool tool = SecretTool.IsMatch(exe), odd = !Installed(path) && path.Contains('\\'), full = (access & 0x1F0000) == 0x1F0000 && exe.Equals("taskmgr.exe", StringComparison.OrdinalIgnoreCase); bool shell = NoReason.Contains(exe); if (!tool && !odd && !full && !shell) continue;
            bool ordinary = !tool && !shell && access == 0x1410; // query and read: updaters ask for this from every program
            Add(f, "lsass " + exe.ToLowerInvariant(), tool ? 3 : ordinary ? 1 : 2, $"{exe} opened the memory of lsass.exe, where Windows keeps logon secrets" + (full ? ", with full rights" : ""), tool ? 9 : ordinary ? 4 : 8, $"{exe} opened the memory that holds passwords", path);
        }
        foreach (var f in store.Facts(Sys, [11], ["TargetFilename", "Image"], _cancel)) if (SecretFile.IsMatch(f.Values[0])) Add(f, "dump", 2, $"A copy of that memory was saved: {Cut(f.Values[0])}", 7, "A copy of the memory that holds passwords was saved", Cut(f.Values[0], 90));
        foreach (var s in _starts)
        {
            bool tool = SecretTool.IsMatch(s.Exe); if (!tool && (s.Command.Length == 0 || !SecretCommand.IsMatch(s.Command))) continue;
            Add(s.F, tool ? "tool " + s.Exe.ToLowerInvariant() : "secret command", 3, tool ? $"{s.Exe} ran, the name of a password theft tool: {Cut(s.Path)}" : $"The command reaches for stored passwords: {Cut(s.Command)}", 8, tool ? $"{s.Exe}, a password theft tool, ran" : "A command reached for stored passwords", Cut(s.Command.Length > 0 ? s.Command : s.Path, 90));
        }
    }

    // ---- hidden connections ----

    static readonly HashSet<string> TunnelTools = new(StringComparer.OrdinalIgnoreCase) { "plink.exe", "chisel.exe", "ngrok.exe", "frpc.exe", "ligolo.exe", "ligolo-ng.exe", "socat.exe", "htran.exe", "lcx.exe", "revsocks.exe" };
    static readonly Regex Forward = new(@"\s-[a-z]*[RLD]\s*""?([^\s:]+:)?\d{1,5}:[^\s:]+:\d{1,5}", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);

    static bool Itself(string address) => System.Net.IPAddress.TryParse(address, out var ip) && System.Net.IPAddress.IsLoopback(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip);

    void Tunnels()
    {
        Draft Lead(Fact f) { var d = For(LeadKind.Tunnel, f.Computer, "tunnel"); d.Event(f); return d; }
        void Name(Draft d, Fact f, int rank, string title, string summary) => d.Name(rank, title, $"{f.Computer}. {summary}", "Administrators use SSH tunnels too, and some support tools connect from the computer to itself.", f, "Where the other end of the connection is", "Who logged on through it", "Whether the tool is still running");
        foreach (var s in _starts)
        {
            bool tool = TunnelTools.Contains(s.Exe), forward = s.Command.Length > 0 && (tool || s.Exe is "ssh.exe" or "putty.exe" or "kitty.exe") && Forward.IsMatch(s.Command); if (!tool && !forward) continue;
            var d = Lead(s.F); if (tool) d.Add("tool", 1, $"{s.Exe} ran, a tool that can carry one connection inside another: {Cut(s.Path)}"); if (forward) d.Add("forward", 1, $"Its command passes a connection on: {Cut(s.Command)}"); if (forward && s.Command.Contains(":3389", StringComparison.Ordinal)) d.Add("rdp", 1, "It passes on port 3389, Remote Desktop");
            Name(d, s.F, forward ? 7 : 3, forward && s.Command.Contains(":3389", StringComparison.Ordinal) ? $"{s.Exe} hid Remote Desktop inside another connection" : forward ? $"{s.Exe} passed a connection through a tunnel" : $"{s.Exe} ran, a tunnel tool", Cut(s.Command.Length > 0 ? s.Command : s.Path, 90));
        }
        // Remote Desktop from a computer to itself makes no sense, unless something passes the connection on.
        foreach (var f in store.Facts(Sec, [4624], ["LogonType", "IpAddress", "TargetUserName", "TargetDomainName"], _cancel))
        {
            if (f.Values[0] != "10" || !Itself(f.Values[1])) continue; string who = Account(f.Values[3], f.Values[2]);
            var d = Lead(f); d.Add("loopback", 2, $"{who} logged on by Remote Desktop from the computer itself ({f.Values[1]}), as happens at the end of a tunnel"); Name(d, f, 6, $"{who} used Remote Desktop from the computer itself", $"The address was {f.Values[1]}.");
        }
        bool Own(string exe) => exe.Length == 0 || exe.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) || exe.Equals("System", StringComparison.OrdinalIgnoreCase) || exe.Equals("mstsc.exe", StringComparison.OrdinalIgnoreCase);
        void Connection(Fact f, string path, string from, string to, string port) { string exe = File(path); if (port != "3389" || Own(exe) || !Itself(to)) return; var d = Lead(f); d.Add("inside", 3, $"{exe} connected to Remote Desktop on the same computer ({to}:{port})"); Name(d, f, 5, $"{exe} connected to Remote Desktop on its own computer", Cut(path, 90)); }
        foreach (var f in store.Facts(Sys, [3], ["Image", "SourceIp", "DestinationIp", "DestinationPort"], _cancel)) Connection(f, f.Values[0], f.Values[1], f.Values[2], f.Values[3]);
        // Windows' own connection records can run to millions, so they are read only when something already points at a tunnel.
        if (_drafts.Values.Any(d => d.Kind == LeadKind.Tunnel)) foreach (var f in store.Facts(Sec, [5156], ["Application", "SourceAddress", "DestAddress", "DestPort", "Direction"], _cancel)) if (f.Values[4] != "%%14592") Connection(f, f.Values[0], f.Values[1], f.Values[2], f.Values[3]);
    }

    // ---- the login screen ----

    /// <summary>Accessibility programs that anyone can open before logging on. Replacing one gives control of the computer without a password.</summary>
    static readonly HashSet<string> LoginTools = new(StringComparer.OrdinalIgnoreCase) { "utilman.exe", "sethc.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe" };
    static readonly Regex WindowsFolder = new(@"^([a-z]:|\\device\\harddiskvolume\d+)\\windows\\(system32|syswow64|sysnative|winsxs)\\", Safe);
    static readonly Regex Shim = new(@"\\appcompatflags\\custom\\(utilman|sethc|osk|magnify|narrator|displayswitch)\.exe", Safe);

    void LoginScreen()
    {
        void Add(Fact f, string code, int weight, string text, int rank, string title, string summary)
        {
            var d = For(LeadKind.Persistence, f.Computer, "login screen"); d.Event(f); d.Add(code, weight, text);
            d.Name(rank, title, $"{f.Computer}. {summary}", "Accessibility products can replace these programs, but that is rare.", f, "Who can reach this login screen, also by Remote Desktop", "What was changed, and by which account", "Whether the change is still there");
        }
        foreach (var s in _starts)
        {
            if (LoginTools.Contains(s.Exe) && s.Path.Contains('\\') && !WindowsFolder.IsMatch(s.Path)) Add(s.F, "place " + s.Exe, 3, $"{s.Exe} ran from {Cut(s.Path)}, not from the Windows folder", 8, $"{s.Exe} was replaced, which opens the login screen", $"{s.Path} started by {s.Parent}");
            else if (LoginTools.Contains(s.Parent) && (Shells.Contains(s.Exe) || s.Exe is "whoami.exe" or "net.exe" or "net1.exe" or "taskmgr.exe" or "explorer.exe") && !(s.Exe.Equals("rundll32.exe", StringComparison.OrdinalIgnoreCase))) Add(s.F, "child " + s.Exe, 3, $"{s.Parent}, a program from the login screen, started {s.Exe}", 7, $"The login screen started {Friendly(s.Exe)}", Cut(s.Command.Length > 0 ? s.Command : s.Path, 90));
        }
        foreach (var f in store.Facts(Sys, [13], ["TargetObject"], _cancel)) if (Shim.Match(f.Values[0]) is { Success: true } m) { string exe = File(m.Value); Add(f, "shim " + exe, 2, $"A compatibility fix was set for {exe}. It can make Windows start another program instead", 6, $"{exe}, a login screen program, was changed", "A compatibility fix was set for it"); }
    }

    // ---- programs copied to another computer ----

    static readonly Regex AdminShare = new(@"\\(admin|[a-z])\$$", Safe);
    static readonly Regex Runnable = new(@"\.(exe|dll|sys|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi)$", Safe);

    void Copies()
    {
        // 0x2 is the right to write data. Listing and reading files is common and does not count.
        var written = store.Facts(Sec, [5145], ["ShareName", "RelativeTargetName", "AccessMask", "SubjectUserName", "SubjectDomainName", "IpAddress"], _cancel)
            .Where(f => (Hex(f.Values[2]) & 0x2) != 0 && AdminShare.IsMatch(f.Values[0]) && Runnable.IsMatch(f.Values[1]) && Person(f.Values[3]) && CorrelationEngine.NormalizeIp(f.Values[5]) is { } ip && !Loopback(ip)).ToList();
        foreach (var g in written.GroupBy(f => (Host: f.Computer.ToLowerInvariant(), Ip: CorrelationEngine.NormalizeIp(f.Values[5])!)))
        {
            var l = g.OrderBy(f => f.Ticks).ToList(); var names = l.Select(f => f.Values[1]).Distinct(StringComparer.OrdinalIgnoreCase).ToList(); string who = Account(l[0].Values[4], l[0].Values[3]); var d = For(LeadKind.Spreading, l[0].Computer, "copied from " + g.Key.Ip); foreach (var f in l) d.Event(f);
            d.Add("copied", 2, $"{who} wrote {N(names.Count, "program or script", "programs or scripts")} from {g.Key.Ip}: {Some(names, 8)}"); d.Add("share", 0, "It used a share that only administrators can reach"); if (names.Any(n => RemoteTool.IsMatch(File(n)))) d.Add("remote tool", 1, "The name matches a tool that runs commands on other computers, such as PsExec");
            d.Name(5, names.Count == 1 ? $"{File(names[0])} was copied here from {g.Key.Ip}" : $"{N(names.Count, "program")} were copied here from {g.Key.Ip}", $"{l[0].Computer}. {Some(names.Select(File), 4)}, by {who}.", "Administrators and software deployment tools copy programs this way.", l[0], $"What {g.Key.Ip} is, and who was using it", "Whether the files ran", $"Whether {who} copied files to other computers too");
        }
    }
}
