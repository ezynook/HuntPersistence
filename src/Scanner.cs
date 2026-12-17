using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using System.Threading;
using System.Xml;
using Microsoft.Win32;

namespace HuntPersistence
{
    public class Scanner
    {
        public List<Finding> Findings = new List<Finding>();
        public List<string> Notes = new List<string>();
        public volatile bool Cancel;
        public Action<string, int> Progress;
        public TimeSpan Elapsed;
        public DateTime StartedAt;
        public double TotalCpu = -1;
        public int ItemsChecked;
        public bool SignatureFailed { get { return sig.Failed; } }
        public ScanOptions Options { get { return opt; } }

        readonly ScanOptions opt;
        readonly List<string> allow;
        readonly SignatureService sig = new SignatureService();
        readonly List<RawEntry> raw = new List<RawEntry>();
        readonly List<string> installRoots = new List<string>();
        readonly Dictionary<int, List<string>> poolConns = new Dictionary<int, List<string>>();
        DateTime recentCut;
        const int CpuSampleMs = 3000;
        const double CpuNotice = 10;   // % ที่ถือว่าใช้ CPU สูง
        const long MemNotice = 1024L * 1024 * 1024;

        static readonly Regex NeverTouchRx = new Regex(
            @"^(WinDefend|WdNisSvc|WdNisDrv|WdFilter|WdBoot|Sense|MsMpSvc|MDCoreSvc|MSSQL.*|SQL.*|W3SVC|WAS|IISADMIN|TermService|LanmanServer|LanmanWorkstation|Schedule|EventLog|BITS|wuauserv|TrustedInstaller|Winmgmt|Dnscache|Netlogon|NTDS|DFSR|DNS|DHCP.*|RpcSs|SamSs|.*Synology.*|TeamViewer|UltraViewService|FlexNet.*|Sentinel.*|AzureArc.*|himds|ftpsvc|MSFTPSVC)$",
            RegexOptions.IgnoreCase);

        public Scanner(ScanOptions options, List<string> allowList)
        {
            opt = options;
            allow = allowList ?? new List<string>();
        }

        void Report(string text, int pct)
        {
            Action<string, int> p = Progress;
            if (p != null) p(text, pct);
        }

        void Step(string text, int pct, Action a)
        {
            if (Cancel) return;
            Report(text, pct);
            try { a(); }
            catch (Exception ex) { Notes.Add(text + " : เกิดข้อผิดพลาด " + ex.Message); }
        }

        // ================================================================ main
        public void Run()
        {
            Stopwatch sw = Stopwatch.StartNew();
            StartedAt = DateTime.Now;
            recentCut = DateTime.Now.AddDays(-opt.RecentDays);
            LoadInstallRoots();

            Step("กำลังตรวจ Services ...", 3, CollectServices);
            Step("กำลังตรวจ Scheduled Tasks ...", 8, CollectTasks);
            Step("กำลังตรวจ Autorun (Run / RunOnce) ...", 14, CollectRunKeys);
            Step("กำลังตรวจ Startup folders ...", 18, CollectStartup);
            Step("กำลังตรวจ WMI subscriptions ...", 22, CollectWmi);
            Step("กำลังตรวจ Drivers ...", 26, CollectDrivers);
            Step("กำลังตรวจการเชื่อมต่อไปยัง mining pool ...", 30, CollectNetwork);
            Step("กำลังวัดการใช้ CPU / RAM ของ process (3 วินาที) ...", 33, CollectProcesses);
            Step("กำลังตรวจ Winlogon / IFEO / Defender ...", 45, CollectOther);

            List<string> paths = new List<string>();
            foreach (RawEntry r in raw)
            {
                if (!string.IsNullOrEmpty(r.Exe)) paths.Add(r.Exe);
            }
            ItemsChecked = raw.Count;
            if (!Cancel)
            {
                Report("กำลังตรวจลายเซ็นดิจิทัล ...", 50);
                sig.Prefetch(paths,
                    delegate(int done, int total)
                    {
                        Report(string.Format("กำลังตรวจลายเซ็นดิจิทัล {0:N0}/{1:N0} ไฟล์", done, total), 50 + (int)(45.0 * done / Math.Max(1, total)));
                    },
                    delegate { return Cancel; });
            }

            Report("กำลังประเมินผล ...", 97);
            EvaluateAll();

            if (sig.Failed) Notes.Add("ตรวจลายเซ็นดิจิทัลบางไฟล์ไม่สำเร็จ ผลของไฟล์เหล่านั้นอาจไม่แม่นยำ");
            if (Cancel) Notes.Add("การสแกนถูกหยุดก่อนเสร็จ ผลลัพธ์อาจไม่ครบ");
            Elapsed = sw.Elapsed;
            Report(Cancel ? "หยุดการสแกนแล้ว" : "สแกนเสร็จสิ้น", 100);
        }

        // ================================================================ helpers
        void LoadInstallRoots()
        {
            foreach (RegistryView v in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                try
                {
                    using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, v))
                    using (RegistryKey k = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
                    {
                        if (k == null) continue;
                        foreach (string sn in k.GetSubKeyNames())
                        {
                            try
                            {
                                using (RegistryKey s = k.OpenSubKey(sn))
                                {
                                    if (s == null) continue;
                                    string loc = Convert.ToString(s.GetValue("InstallLocation"));
                                    if (string.IsNullOrWhiteSpace(loc)) continue;
                                    loc = loc.Trim().Trim('"').TrimEnd('\\');
                                    if (loc.Length > 6 && !Util.IsRisky(loc) && !Util.IsUnderWindows(loc + "\\x") && !installRoots.Contains(loc))
                                        installRoots.Add(loc);
                                }
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }
        }

        bool IsInstalled(string p)
        {
            if (string.IsNullOrEmpty(p)) return false;
            foreach (string r in installRoots)
            {
                if (Util.IsUnder(p, r)) return true;
            }
            return false;
        }

        bool IsAllowed(string name, string cmd, string path)
        {
            foreach (string a in allow)
            {
                if (Util.WildMatch(name, a) || Util.WildMatch(cmd, a) || Util.WildMatch(path, a)) return true;
            }
            return false;
        }

        static bool IsMasquerade(string path)
        {
            string name;
            try { name = Path.GetFileName(path); } catch { return false; }
            if (!Detect.MasqueradeNames.Contains(name)) return false;
            string dir;
            try { dir = Path.GetDirectoryName(path).TrimEnd('\\'); } catch { return false; }
            string w = Util.WinDir;
            if (string.Equals(dir, w + @"\System32", StringComparison.OrdinalIgnoreCase)) return false;
            if (string.Equals(dir, w + @"\SysWOW64", StringComparison.OrdinalIgnoreCase)) return false;
            if (Util.IsUnder(path, w + @"\WinSxS") || Util.IsUnder(path, w + @"\servicing")) return false;
            if (string.Equals(name, "explorer.exe", StringComparison.OrdinalIgnoreCase) && string.Equals(dir, w, StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        void AddRaw(RawEntry r)
        {
            r.Exe = !string.IsNullOrEmpty(r.ExeOverride) ? r.ExeOverride : Util.ParseExe(r.Command);
            if (Util.IsInterpreter(r.Exe)) r.Targets = Util.FindTargets(r.Command);
            raw.Add(r);
        }

        void AddFinding(Finding f)
        {
            if (IsAllowed(f.Name, f.Command, f.Path)) return;
            Findings.Add(f);
        }

        static Finding NewFinding(Level lvl, string cat, string name, string reason, string cmd, string path, Kind kind)
        {
            Finding f = new Finding();
            f.Level = lvl;
            f.Category = cat;
            f.Name = name ?? "";
            f.Reason = reason ?? "";
            f.Command = cmd ?? "";
            f.Path = path ?? "";
            f.Kind = kind;
            return f;
        }

        static string SignerText(SigInfo s)
        {
            if (!s.Exists) return "ไม่พบไฟล์";
            if (s.Unknown) return "ตรวจไม่ได้";
            if (s.Valid) return Util.SignerName(s.Signer);
            if (s.Status == "NotSigned" || s.Status == "UnknownError") return "ไม่มีลายเซ็น";
            return "ไม่ถูกต้อง (" + s.Status + ")";
        }

        static void Raise(ref Level l, Level to)
        {
            if (to > l) l = to;
        }

        // ================================================================ collectors
        void CollectServices()
        {
            using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                "SELECT Name, DisplayName, PathName, State, StartMode, ProcessId, ServiceType FROM Win32_Service"))
            {
                foreach (ManagementBaseObject mo in s.Get())
                {
                    string name = Util.Str(mo["Name"]);
                    string path = Util.Str(mo["PathName"]);
                    RawEntry r = new RawEntry();
                    r.Category = "Service";
                    r.Name = name;
                    r.Command = path;
                    r.Kind = Kind.Service;
                    r.Data["Name"] = name;
                    r.Data["Display"] = Util.Str(mo["DisplayName"]);
                    r.Data["Pid"] = Util.Str(mo["ProcessId"]);
                    r.Data["State"] = Util.Str(mo["State"]);
                    r.Data["StartMode"] = Util.Str(mo["StartMode"]);
                    r.Data["Own"] = Util.Str(mo["ServiceType"]) == "Own Process" ? "1" : "0";
                    if (path.IndexOf("svchost.exe", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        string dll = ReadServiceDll(name);
                        if (!string.IsNullOrEmpty(dll)) r.ExeOverride = Util.NormalizePath(dll);
                    }
                    r.NeverTouch = NeverTouchRx.IsMatch(name);
                    AddRaw(r);
                }
            }
        }

        static string ReadServiceDll(string name)
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name + @"\Parameters"))
                {
                    if (k != null)
                    {
                        string v = Convert.ToString(k.GetValue("ServiceDll"));
                        if (!string.IsNullOrEmpty(v)) return v;
                    }
                }
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name))
                {
                    if (k != null) return Convert.ToString(k.GetValue("ServiceDll"));
                }
            }
            catch { }
            return null;
        }

        void CollectTasks()
        {
            string root = Path.Combine(Util.WinDir, @"System32\Tasks");
            foreach (string f in EnumerateFiles(root))
            {
                if (Cancel) return;
                try
                {
                    XmlDocument doc = new XmlDocument();
                    doc.Load(f);
                    XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
                    ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
                    string taskPath = f.Substring(root.Length);
                    bool enabled = true;
                    XmlNode en = doc.SelectSingleNode("//t:Settings/t:Enabled", ns);
                    if (en != null && en.InnerText.Trim().Equals("false", StringComparison.OrdinalIgnoreCase)) enabled = false;
                    XmlNodeList execs = doc.SelectNodes("//t:Actions/t:Exec", ns);
                    if (execs == null) continue;
                    foreach (XmlNode ex in execs)
                    {
                        XmlNode c = ex.SelectSingleNode("t:Command", ns);
                        XmlNode a = ex.SelectSingleNode("t:Arguments", ns);
                        if (c == null || string.IsNullOrWhiteSpace(c.InnerText)) continue;
                        string exe = Environment.ExpandEnvironmentVariables(c.InnerText.Trim()).Trim('"');
                        string cmd = ("\"" + exe + "\" " + (a != null ? a.InnerText : "")).Trim();
                        RawEntry r = new RawEntry();
                        r.Category = "Scheduled Task";
                        r.Name = taskPath + (enabled ? "" : "  (ปิดใช้งาน)");
                        r.Command = cmd;
                        r.Kind = Kind.Task;
                        r.Data["TaskPath"] = taskPath;
                        r.Data["File"] = f;
                        AddRaw(r);
                    }
                }
                catch { }
            }
        }

        void CollectRunKeys()
        {
            string[] machineSubs =
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
            };
            string[] userSubs =
            {
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
            };
            using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            {
                foreach (string s in machineSubs) ReadRun(hklm, "HKLM", s);
            }
            using (RegistryKey hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
            {
                foreach (string sid in hku.GetSubKeyNames())
                {
                    if (!(Regex.IsMatch(sid, @"^S-1-5-21-[\d-]+$") || sid == ".DEFAULT" || sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20")) continue;
                    foreach (string s in userSubs) ReadRun(hku, "HKU", sid + "\\" + s);
                }
            }
            Notes.Add("Run key ของ user ที่ไม่ได้ล็อกอินอยู่ (hive ไม่ได้โหลด) จะไม่ถูกตรวจ");
        }

        void ReadRun(RegistryKey baseKey, string hive, string sub)
        {
            try
            {
                using (RegistryKey k = baseKey.OpenSubKey(sub))
                {
                    if (k == null) return;
                    foreach (string vn in k.GetValueNames())
                    {
                        string val = Convert.ToString(k.GetValue(vn));
                        if (string.IsNullOrWhiteSpace(val)) continue;
                        RawEntry r = new RawEntry();
                        r.Category = "Autorun (Run key)";
                        r.Name = hive + "\\" + sub + "  →  " + (vn.Length == 0 ? "(Default)" : vn);
                        r.Command = val;
                        r.Kind = Kind.RunValue;
                        r.Data["Hive"] = hive;
                        r.Data["SubKey"] = sub;
                        r.Data["Value"] = vn;
                        AddRaw(r);
                    }
                }
            }
            catch { }
        }

        void CollectStartup()
        {
            List<string> dirs = new List<string>();
            dirs.Add(Path.Combine(Util.ProgramData, @"Microsoft\Windows\Start Menu\Programs\StartUp"));
            string usersRoot = Path.Combine(Path.GetPathRoot(Util.WinDir), "Users");
            try
            {
                foreach (string u in Directory.GetDirectories(usersRoot))
                    dirs.Add(Path.Combine(u, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
            }
            catch { }

            foreach (string d in dirs)
            {
                string[] files;
                try { if (!Directory.Exists(d)) continue; files = Directory.GetFiles(d); }
                catch { continue; }
                foreach (string f in files)
                {
                    string name = Path.GetFileName(f);
                    if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    string ext = Path.GetExtension(f);
                    if (ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        string target, args;
                        if (!Util.ResolveShortcut(f, out target, out args) || string.IsNullOrEmpty(target)) continue;
                        RawEntry r = new RawEntry();
                        r.Category = "Startup folder";
                        r.Name = f;
                        r.Command = ("\"" + target + "\" " + args).Trim();
                        r.Kind = Kind.StartupFile;
                        r.Data["Path"] = f;
                        AddRaw(r);
                    }
                    else if (Detect.ExeExt.Contains(ext))
                    {
                        RawEntry r = new RawEntry();
                        r.Category = "Startup folder";
                        r.Name = f;
                        r.Command = "\"" + f + "\"";
                        r.Kind = Kind.StartupFile;
                        r.Data["Path"] = f;
                        AddRaw(r);
                    }
                    else
                    {
                        string txt = Util.ReadText(f, 3 * 1024 * 1024);
                        List<string> strong = Detect.ScriptStrong(txt);
                        Finding fi = strong.Count > 0
                            ? NewFinding(Level.High, "Startup folder", f, "สคริปต์ใน Startup folder มีโค้ดอันตราย: " + string.Join(", ", strong), f, f, Kind.StartupFile)
                            : NewFinding(Level.Medium, "Startup folder", f, "ไฟล์สคริปต์ (ไม่ใช่ทางลัด) วางอยู่ใน Startup folder จะรันทุกครั้งที่ล็อกอิน", f, f, Kind.StartupFile);
                        fi.Data["Path"] = f;
                        fi.Signer = "-";
                        AddFinding(fi);
                    }
                }
            }
        }

        void CollectWmi()
        {
            ManagementScope sc = new ManagementScope(@"\\.\root\subscription");
            sc.Connect();
            foreach (string cls in new[] { "CommandLineEventConsumer", "ActiveScriptEventConsumer" })
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(sc, new ObjectQuery("SELECT * FROM " + cls)))
                {
                    foreach (ManagementBaseObject mo in s.Get())
                    {
                        string name = Util.Str(mo["Name"]);
                        if (name.StartsWith("SCM Event Log", StringComparison.OrdinalIgnoreCase)) continue;
                        string cmd = cls == "CommandLineEventConsumer" ? Util.Str(mo["CommandLineTemplate"]) : Util.Str(mo["ScriptText"]);
                        if (cmd.Length == 0 && cls == "ActiveScriptEventConsumer") cmd = Util.Str(mo["ScriptFileName"]);
                        Finding f = NewFinding(Level.High, "WMI Persistence", name,
                            "WMI Event Consumer ที่สั่งรันคำสั่ง/สคริปต์อัตโนมัติ เป็นวิธีฝังตัวที่ไม่ควรมีในระบบปกติ", cmd, "", Kind.Wmi);
                        f.Data["Class"] = cls;
                        f.Data["Name"] = name;
                        f.Signer = "-";
                        AddFinding(f);
                    }
                }
            }
        }

        void CollectDrivers()
        {
            using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Name, PathName, State, StartMode FROM Win32_SystemDriver"))
            {
                foreach (ManagementBaseObject mo in s.Get())
                {
                    string pn = Util.NormalizePath(Util.Str(mo["PathName"]));
                    if (string.IsNullOrEmpty(pn)) continue;
                    RawEntry r = new RawEntry();
                    r.Category = "Driver";
                    r.Name = Util.Str(mo["Name"]);
                    r.Command = pn;
                    r.ExeOverride = pn;
                    r.Kind = Kind.Driver;
                    r.Data["Name"] = r.Name;
                    r.Data["State"] = Util.Str(mo["State"]);
                    r.NeverTouch = NeverTouchRx.IsMatch(r.Name);
                    AddRaw(r);
                }
            }
        }

        static Dictionary<int, TimeSpan> SnapCpu()
        {
            Dictionary<int, TimeSpan> d = new Dictionary<int, TimeSpan>();
            foreach (Process p in Process.GetProcesses())
            {
                try { d[p.Id] = p.TotalProcessorTime; }
                catch { }
                finally { p.Dispose(); }
            }
            return d;
        }

        Dictionary<int, double> SampleCpu(int ms)
        {
            Dictionary<int, TimeSpan> a = SnapCpu();
            Stopwatch sw = Stopwatch.StartNew();
            Thread.Sleep(ms);
            Dictionary<int, TimeSpan> b = SnapCpu();
            double el = sw.Elapsed.TotalMilliseconds * Environment.ProcessorCount;
            Dictionary<int, double> res = new Dictionary<int, double>();
            double total = 0;
            foreach (KeyValuePair<int, TimeSpan> kv in b)
            {
                TimeSpan t0;
                if (!a.TryGetValue(kv.Key, out t0)) continue;
                double pct = Math.Max(0, (kv.Value - t0).TotalMilliseconds) / el * 100.0;
                res[kv.Key] = pct;
                if (kv.Key != 0) total += pct;
            }
            TotalCpu = Math.Min(100, total);
            return res;
        }

        /// <summary>หา process ที่เชื่อมต่อออกไปยังพอร์ตที่ mining pool ใช้ (จาก netstat -ano)</summary>
        void CollectNetwork()
        {
            string o;
            Util.Run(Path.Combine(Util.WinDir, @"System32\NETSTAT.EXE"), "-ano -p TCP", 30000, out o);
            string o6;
            Util.Run(Path.Combine(Util.WinDir, @"System32\NETSTAT.EXE"), "-ano -p TCPv6", 30000, out o6);
            foreach (string line in ((o ?? "") + "\n" + (o6 ?? "")).Split('\n'))
            {
                string[] c = line.Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (c.Length < 5 || !c[0].StartsWith("TCP", StringComparison.OrdinalIgnoreCase)) continue;
                if (c[3] != "ESTABLISHED" && c[3] != "SYN_SENT") continue;
                string remote = c[2];
                int colon = remote.LastIndexOf(':');
                int port, pid;
                if (colon < 0 || !int.TryParse(remote.Substring(colon + 1), out port) || !int.TryParse(c[4], out pid)) continue;
                string host = remote.Substring(0, colon).Trim('[', ']');
                if (host.StartsWith("127.") || host == "::1" || host == "0.0.0.0") continue;
                if (!Detect.PoolPorts.Contains(port)) continue;
                List<string> l;
                if (!poolConns.TryGetValue(pid, out l)) { l = new List<string>(); poolConns[pid] = l; }
                if (!l.Contains(remote)) l.Add(remote);
            }
        }

        void CollectProcesses()
        {
            Dictionary<int, double> cpu = SampleCpu(CpuSampleMs);
            int self = Process.GetCurrentProcess().Id;
            using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT ProcessId, Name, ExecutablePath, CommandLine, WorkingSetSize FROM Win32_Process"))
            {
                foreach (ManagementBaseObject mo in s.Get())
                {
                    int pid;
                    if (!int.TryParse(Util.Str(mo["ProcessId"]), out pid) || pid <= 4 || pid == self) continue;
                    string name = Util.Str(mo["Name"]);
                    string exe = Util.Str(mo["ExecutablePath"]);
                    string cmd = Util.Str(mo["CommandLine"]);
                    long mem;
                    long.TryParse(Util.Str(mo["WorkingSetSize"]), out mem);
                    double c;
                    if (!cpu.TryGetValue(pid, out c)) c = -1;
                    bool pool = poolConns.ContainsKey(pid);
                    if (exe.Length == 0)
                    {
                        if (c >= CpuNotice || pool)
                        {
                            Finding inf = NewFinding(pool ? Level.Medium : Level.Info, "Process", name + " (PID " + pid + ")",
                                string.Format("ใช้ CPU {0:0.#}%", Math.Max(0, c)) + (pool ? "; เชื่อมต่อพอร์ต mining pool " + string.Join(", ", poolConns[pid].ToArray()) : "") +
                                " (process ที่ป้องกันไว้ อ่าน path ไม่ได้)", cmd, "", Kind.ReportOnly);
                            Findings.Add(inf);
                        }
                        continue;
                    }
                    // เก็บเฉพาะ process ที่น่าสนใจ: กิน CPU/RAM สูง, เป็นตัวรันสคริปต์, อยู่ในโฟลเดอร์เสี่ยง, ชื่อ/คำสั่งแบบ miner, ต่อ pool
                    bool interp = Util.IsInterpreter(exe);
                    bool interesting = c >= CpuNotice || pool || interp || Util.IsRisky(exe) || IsMasquerade(exe)
                                       || Detect.MinerName.IsMatch(name) || Detect.MinerCmd.IsMatch(cmd) || Detect.BadCmd.IsMatch(cmd)
                                       || (mem >= MemNotice && !Util.IsUnderWindows(exe));
                    if (!interesting) continue;
                    RawEntry r = new RawEntry();
                    r.Category = interp ? "สคริปต์ที่กำลังรัน" : "Process";
                    r.Name = name + " (PID " + pid + ")";
                    r.Command = cmd.Length > 0 ? cmd : "\"" + exe + "\"";
                    r.ExeOverride = exe;
                    r.Kind = Kind.Process;
                    r.Cpu = c;
                    r.Data["Pid"] = pid.ToString();
                    r.Data["Mem"] = mem.ToString();
                    if (pool) r.Data["Pool"] = string.Join(", ", poolConns[pid].ToArray());
                    AddRaw(r);
                }
            }
        }

        void CollectOther()
        {
            // Winlogon
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"))
                {
                    if (k != null)
                    {
                        string shell = Convert.ToString(k.GetValue("Shell")).Trim();
                        if (shell.Length > 0 && !shell.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
                            AddFinding(NewFinding(Level.Medium, "Winlogon", "Shell", "ค่า Shell ไม่ใช่ explorer.exe (ตรวจและแก้ด้วยตนเอง)", shell, "", Kind.ReportOnly));
                        string ui = Convert.ToString(k.GetValue("Userinit")).Trim().TrimEnd(',');
                        if (ui.Length > 0 && !ui.Equals(Util.WinDir + @"\system32\userinit.exe", StringComparison.OrdinalIgnoreCase))
                            AddFinding(NewFinding(Level.Medium, "Winlogon", "Userinit", "ค่า Userinit ผิดไปจากค่ามาตรฐาน (ตรวจและแก้ด้วยตนเอง)", ui, "", Kind.ReportOnly));
                    }
                }
            }
            catch { }

            // IFEO Debugger + AppInit_DLLs ทั้ง 64/32-bit
            foreach (RegistryView v in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                try
                {
                    using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, v))
                    {
                        using (RegistryKey ifeo = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"))
                        {
                            if (ifeo != null)
                            {
                                foreach (string sn in ifeo.GetSubKeyNames())
                                {
                                    try
                                    {
                                        using (RegistryKey s = ifeo.OpenSubKey(sn))
                                        {
                                            string dbg = s == null ? "" : Convert.ToString(s.GetValue("Debugger"));
                                            if (!string.IsNullOrWhiteSpace(dbg))
                                                AddFinding(NewFinding(Level.Medium, "IFEO Debugger", sn, "มีการตั้ง Debugger ให้รันโปรแกรมอื่นแทน " + sn + " (ตรวจและแก้ด้วยตนเอง)", dbg, "", Kind.ReportOnly));
                                        }
                                    }
                                    catch { }
                                }
                            }
                        }
                        using (RegistryKey w = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"))
                        {
                            if (w != null)
                            {
                                string dlls = Convert.ToString(w.GetValue("AppInit_DLLs"));
                                string load = Convert.ToString(w.GetValue("LoadAppInit_DLLs"));
                                if (!string.IsNullOrWhiteSpace(dlls) && load == "1")
                                    AddFinding(NewFinding(Level.Medium, "AppInit_DLLs", "AppInit_DLLs (" + v + ")", "เปิดใช้ AppInit_DLLs ซึ่งจะโหลด DLL เข้าทุกโปรแกรม (ตรวจและแก้ด้วยตนเอง)", dlls, "", Kind.ReportOnly));
                            }
                        }
                    }
                }
                catch { }
            }

            // Windows Defender
            try
            {
                ManagementScope ds = new ManagementScope(@"\\.\root\Microsoft\Windows\Defender");
                ds.Connect();
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(ds, new ObjectQuery("SELECT * FROM MSFT_MpComputerStatus")))
                {
                    foreach (ManagementBaseObject mo in s.Get())
                    {
                        object rt = mo["RealTimeProtectionEnabled"];
                        if (rt is bool && !(bool)rt)
                        {
                            Finding f = NewFinding(Level.Medium, "Windows Defender", "Real-time protection ปิดอยู่",
                                "เครื่องไม่มีการป้องกันแบบ real-time ติ๊กรายการนี้แล้วกด 'กักกันที่เลือก' เพื่อเปิดกลับ", "Set-MpPreference -DisableRealtimeMonitoring $false", "", Kind.DefenderRealtime);
                            f.Signer = "-";
                            Findings.Add(f);
                        }
                    }
                }
                Dictionary<string, string> names = new Dictionary<string, string>();
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(ds, new ObjectQuery("SELECT ThreatID, ThreatName FROM MSFT_MpThreat")))
                {
                    foreach (ManagementBaseObject mo in s.Get()) names[Util.Str(mo["ThreatID"])] = Util.Str(mo["ThreatName"]);
                }
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(ds, new ObjectQuery("SELECT * FROM MSFT_MpThreatDetection")))
                {
                    foreach (ManagementBaseObject mo in s.Get())
                    {
                        string id = Util.Str(mo["ThreatID"]);
                        string tn;
                        if (!names.TryGetValue(id, out tn)) tn = "ThreatID " + id;
                        DateTime when = DateTime.MinValue;
                        try { when = ManagementDateTimeConverter.ToDateTime(Util.Str(mo["InitialDetectionTime"])); } catch { }
                        string res = "";
                        string[] rs = mo["Resources"] as string[];
                        if (rs != null && rs.Length > 0) res = string.Join(" | ", rs.Take(3).ToArray()) + (rs.Length > 3 ? " ... (+" + (rs.Length - 3) + ")" : "");
                        Level lv = when >= recentCut ? Level.Medium : Level.Info;
                        Finding f = NewFinding(lv, "Defender เคยตรวจพบ", tn,
                            "Defender ตรวจพบเมื่อ " + (when == DateTime.MinValue ? "?" : when.ToString("yyyy-MM-dd HH:mm")) + " (ประวัติ ไม่ใช่สถานะปัจจุบัน)", "", res, Kind.ReportOnly);
                        f.Signer = "-";
                        Findings.Add(f);
                    }
                }
            }
            catch (Exception ex)
            {
                Notes.Add("อ่านข้อมูล Windows Defender ไม่ได้: " + ex.Message);
            }
        }

        // ================================================================ util
        IEnumerable<string> EnumerateFiles(string root)
        {
            Stack<string> st = new Stack<string>();
            st.Push(root);
            while (st.Count > 0)
            {
                string dir = st.Pop();
                string[] files = null, subs = null;
                try { files = Directory.GetFiles(dir); } catch { }
                try { subs = Directory.GetDirectories(dir); } catch { }
                if (files != null) foreach (string f in files) yield return f;
                if (subs != null) foreach (string s in subs) st.Push(s);
            }
        }

        // ================================================================ evaluate
        void EvaluateAll()
        {
            Dictionary<string, Finding> taskBest = new Dictionary<string, Finding>(StringComparer.OrdinalIgnoreCase);
            foreach (RawEntry r in raw)
            {
                Finding f;
                try { f = EvaluateRaw(r); } catch { f = null; }
                if (f == null) continue;
                if (r.Kind == Kind.Task)
                {
                    string tp = r.Get("TaskPath");
                    Finding prev;
                    if (taskBest.TryGetValue(tp, out prev))
                    {
                        if (f.Level > prev.Level) { f.Reason = f.Reason + "; " + prev.Reason; f.Files.AddRange(prev.Files); taskBest[tp] = f; }
                        else { prev.Reason = prev.Reason + "; " + f.Reason; prev.Files.AddRange(f.Files); }
                        continue;
                    }
                    taskBest[tp] = f;
                    continue;
                }
                AddFinding(f);
            }
            foreach (Finding t in taskBest.Values) AddFinding(t);

            // process ที่เป็นตัวเดียวกับ service/task ที่รายงานแล้ว: รวม CPU เข้าไปแทนการแสดงซ้ำ
            Dictionary<string, Finding> byPath = new Dictionary<string, Finding>(StringComparer.OrdinalIgnoreCase);
            foreach (Finding f in Findings)
            {
                if (f.Kind != Kind.Process && f.Kind != Kind.ReportOnly && !string.IsNullOrEmpty(f.Path) && !byPath.ContainsKey(f.Path)) byPath[f.Path] = f;
            }
            List<Finding> dupProc = new List<Finding>();
            foreach (Finding f in Findings)
            {
                if (f.Kind != Kind.Process || string.IsNullOrEmpty(f.Path)) continue;
                Finding owner;
                if (byPath.TryGetValue(f.Path, out owner) && owner.Level >= f.Level)
                {
                    owner.Reason = owner.Reason + "; กำลังรันอยู่ในชื่อ " + f.Name;
                    dupProc.Add(f);
                }
            }
            foreach (Finding f in dupProc) Findings.Remove(f);

            Findings = Findings
                .OrderByDescending(x => (int)x.Level)
                .ThenBy(x => x.Category)
                .ThenBy(x => x.Name)
                .ToList();
        }

        static void AddOnce(List<string> l, string s)
        {
            if (!l.Contains(s, StringComparer.OrdinalIgnoreCase)) l.Add(s);
        }

        /// <summary>หาไฟล์ config ของ miner (config.json ฯลฯ) ที่วางอยู่ข้างตัวโปรแกรม</summary>
        static string FindMinerConfig(string exe)
        {
            try
            {
                if (string.IsNullOrEmpty(exe) || Util.IsUnderWindows(exe) && !Util.IsRisky(exe)) return null;
                string dir = Path.GetDirectoryName(exe);
                foreach (string n in new[] { "config.json", "pools.txt", "config.txt", "pools.json", "start.bat", "run.bat" })
                {
                    string p = Path.Combine(dir, n);
                    if (File.Exists(p) && Detect.MinerConfig(Util.ReadText(p, 1024 * 1024))) return p;
                }
            }
            catch { }
            return null;
        }

        Finding EvaluateRaw(RawEntry r)
        {
            string exe = r.Exe;
            string cmd = r.Command ?? "";
            if (IsAllowed(r.Name, cmd, exe)) return null;
            SigInfo si = sig.Get(exe);
            List<string> why = new List<string>();
            List<string> files = new List<string>();
            Level lvl = Level.Info;
            bool interp = Util.IsInterpreter(exe);
            bool risky = Util.IsRisky(exe);
            string exeName = "";
            try { if (!string.IsNullOrEmpty(exe)) exeName = Path.GetFileName(exe); } catch { }

            // ---------- ขุดเหรียญ
            if (exeName.Length > 0 && Detect.MinerName.IsMatch(exeName))
            {
                lvl = Level.High;
                why.Add("ชื่อโปรแกรมตรงกับโปรแกรมขุดเหรียญคริปโต (" + exeName + ")");
                AddOnce(files, exe);
            }
            if (Detect.MinerCmd.IsMatch(cmd))
            {
                lvl = Level.High;
                why.Add("คำสั่งมีพารามิเตอร์ / โดเมน mining pool ของโปรแกรมขุดเหรียญ");
                if (!interp && !string.IsNullOrEmpty(exe)) AddOnce(files, exe);
            }
            string mcfg = r.Kind == Kind.Driver ? null : FindMinerConfig(exe);
            if (mcfg != null)
            {
                lvl = Level.High;
                why.Add("พบไฟล์ตั้งค่า miner ข้างตัวโปรแกรม: " + mcfg);
                AddOnce(files, mcfg);
                if (!interp) AddOnce(files, exe);
            }
            string pool = r.Get("Pool");
            int spid;
            List<string> pc;
            if (pool.Length == 0 && int.TryParse(r.Get("Pid"), out spid) && spid > 4 && poolConns.TryGetValue(spid, out pc))
                pool = string.Join(", ", pc.ToArray());
            if (pool.Length > 0)
            {
                Raise(ref lvl, si.Valid && !risky ? Level.Medium : Level.High);
                why.Add("กำลังเชื่อมต่อไปยังพอร์ตที่ mining pool ใช้: " + pool);
            }

            // ---------- คำสั่งอันตราย
            if (r.Kind != Kind.Driver && Detect.BadCmd.IsMatch(cmd))
            {
                lvl = Level.High;
                why.Add("คำสั่งมีรูปแบบ เข้ารหัส / ดาวน์โหลดโค้ด / ปิดการป้องกัน / ขุดเหรียญ");
            }

            // ---------- สคริปต์ที่ถูกสั่งรัน
            if (interp)
            {
                List<string> weakCmd = Detect.ScriptWeak(cmd);
                if (weakCmd.Count >= 2)
                {
                    Raise(ref lvl, Level.Medium);
                    why.Add("บรรทัดคำสั่งมีหลายพฤติกรรมที่มัลแวร์มักใช้: " + string.Join(", ", weakCmd.ToArray()));
                }
                foreach (string t in r.Targets)
                {
                    if (Util.IsRisky(t))
                    {
                        lvl = Level.High;
                        why.Add("สั่งรันไฟล์จากโฟลเดอร์เสี่ยง: " + t);
                        AddOnce(files, t);
                        continue;
                    }
                    if (!Detect.IsScriptFile(t)) continue;
                    string txt = Util.ReadText(t, 3 * 1024 * 1024);
                    List<string> strong = Detect.ScriptStrong(txt);
                    if (strong.Count > 0)
                    {
                        lvl = Level.High;
                        why.Add("สคริปต์ปลายทางมีโค้ดอันตราย (" + string.Join(", ", strong.ToArray()) + "): " + t);
                        AddOnce(files, t);
                        continue;
                    }
                    if (Detect.MinerConfig(txt))
                    {
                        lvl = Level.High;
                        why.Add("สคริปต์ปลายทางตั้งค่าการขุดเหรียญ: " + t);
                        AddOnce(files, t);
                        continue;
                    }
                    List<string> weak = Detect.ScriptWeak(txt);
                    if (weak.Count >= 2 && !(Util.IsUnderWindows(t) || Util.IsUnderProgramFiles(t)))
                    {
                        Raise(ref lvl, Level.Medium);
                        why.Add("สคริปต์ที่ตั้งให้รันมีหลายพฤติกรรมน่าสงสัย (" + string.Join(", ", weak.ToArray()) + "): " + t);
                        AddOnce(files, t);
                    }
                }
            }

            if (!string.IsNullOrEmpty(exe) && IsMasquerade(exe))
            {
                lvl = Level.High;
                why.Add("ชื่อเหมือนไฟล์ระบบแต่อยู่ผิดที่: " + exe);
                AddOnce(files, exe);
            }

            // ---------- ลายเซ็น
            bool unsignedNotInstalled = false;
            if (si.Exists)
            {
                if (si.Unknown)
                {
                    if (risky) { Raise(ref lvl, Level.Medium); why.Add("ตรวจลายเซ็นไม่ได้ และไฟล์อยู่ในโฟลเดอร์เสี่ยง"); }
                }
                else if (si.Valid)
                {
                    if (!si.IsMicrosoft && risky) { Raise(ref lvl, Level.Medium); why.Add("มีลายเซ็น แต่ไฟล์อยู่ในโฟลเดอร์เสี่ยง"); }
                }
                else if (si.Tampered)
                {
                    lvl = Level.High;
                    why.Add("ลายเซ็นไม่ตรงกับไฟล์ (ไฟล์ถูกแก้ไขหลังลงนาม)");
                    AddOnce(files, exe);
                }
                else if (IsInstalled(exe))
                {
                    // โปรแกรมที่ติดตั้งผ่าน installer: ถือว่าปกติ
                }
                else if (risky)
                {
                    lvl = Level.High;
                    why.Add("ไม่มีลายเซ็นดิจิทัล และอยู่ในโฟลเดอร์เสี่ยง (Temp / AppData / ProgramData ฯลฯ)");
                    AddOnce(files, exe);
                }
                else if (!interp)
                {
                    unsignedNotInstalled = true;
                    if (Util.IsUnderWindows(exe))
                    {
                        Raise(ref lvl, Level.Medium);
                        why.Add("ไฟล์ในโฟลเดอร์ Windows แต่ไม่มีลายเซ็นดิจิทัล");
                    }
                }
            }
            else if (!string.IsNullOrEmpty(exe) && risky && r.Kind != Kind.Process)
            {
                Raise(ref lvl, Level.Medium);
                why.Add("ไฟล์ปลายทางไม่มีอยู่แล้ว แต่รายการยังค้างอยู่");
            }

            if (r.Kind == Kind.Driver && lvl == Level.Info && si.Exists && !si.IsMicrosoft && Regex.IsMatch(r.Get("Name"), "^[a-z]{8}$"))
            {
                lvl = Level.Medium;
                why.Add("ชื่อ driver เป็นตัวอักษรสุ่ม 8 ตัว และไม่ได้ลงนามโดย Microsoft");
            }

            // ---------- ใช้ทรัพยากรสูง
            if (r.Kind == Kind.Process)
            {
                long mem;
                long.TryParse(r.Get("Mem"), out mem);
                if (r.Cpu >= CpuNotice)
                {
                    if (interp) { Raise(ref lvl, Level.Medium); why.Add("สคริปต์ / ตัวแปลภาษากำลังใช้ CPU สูง"); }
                    else if (unsignedNotInstalled && !Util.IsUnderProgramFiles(exe)) { Raise(ref lvl, Level.Medium); why.Add("ใช้ CPU สูง และไม่มีลายเซ็นดิจิทัล"); }
                }
                if (interp && mem >= MemNotice) { Raise(ref lvl, Level.Medium); why.Add(string.Format("สคริปต์ใช้ RAM สูง ({0:N0} MB)", mem / 1048576)); }
                List<string> head = new List<string>();
                if (r.Cpu >= CpuNotice) head.Add(string.Format("ใช้ CPU {0:0.#}%", r.Cpu));
                if (mem >= MemNotice) head.Add(string.Format("RAM {0:N0} MB", mem / 1048576));
                why.InsertRange(0, head);
            }

            if (r.NeverTouch && lvl == Level.High)
            {
                lvl = Level.Medium;
                why.Add("เป็นบริการสำคัญของระบบ/แอป จึงลดเหลือ 'ควรตรวจสอบ' โปรดยืนยันเองก่อนจัดการ");
            }

            if (lvl == Level.Info)
            {
                if (r.Kind == Kind.Process && r.Cpu >= CpuNotice)
                {
                    Finding inf = Make(r, Level.Info, why, files, si);
                    inf.Kind = Kind.ReportOnly;
                    return inf;
                }
                return null;
            }
            return Make(r, lvl, why, files, si);
        }

        static Finding Make(RawEntry r, Level lvl, List<string> why, List<string> files, SigInfo si)
        {
            Finding f = new Finding();
            f.Level = lvl;
            f.Category = r.Category;
            f.Name = r.Name;
            f.Reason = string.Join("; ", why.ToArray());
            f.Command = r.Command ?? "";
            f.Path = r.Exe ?? "";
            f.Signer = SignerText(si);
            f.Kind = r.Kind;
            foreach (KeyValuePair<string, string> kv in r.Data) f.Data[kv.Key] = kv.Value;
            foreach (string p in files)
            {
                if (!f.Files.Contains(p)) f.Files.Add(p);
            }
            return f;
        }
    }
}
