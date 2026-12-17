using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;

namespace HuntPersistence
{
    public class Remediator
    {
        public string SessionDir;
        public string QuarantineDir;
        public string Stamp;
        static readonly string Sys32 = Path.Combine(Util.WinDir, "System32");
        static readonly HashSet<string> Critical = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "csrss.exe", "lsass.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe", "svchost.exe",
            "System", "Registry", "MsMpEng.exe", "explorer.exe", "dwm.exe", "w3wp.exe", "sqlservr.exe"
        };

        static readonly object manifestLock = new object();

        public void Begin()
        {
            Stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
            SessionDir = Path.Combine(Util.AppRoot, "Sessions", Stamp);
            QuarantineDir = Path.Combine(Util.QuarantineRoot, Stamp);
            Directory.CreateDirectory(SessionDir);
            Directory.CreateDirectory(QuarantineDir);
        }

        static string Exe(string name)
        {
            return Path.Combine(Sys32, name);
        }

        static int Cmd(string exe, string args, List<string> log, int timeout)
        {
            string o;
            int rc = Util.Run(Exe(exe), args, timeout, out o);
            if (rc != 0 && log != null)
            {
                string t = (o ?? "").Trim().Replace("\r", " ").Replace("\n", " ");
                if (t.Length > 200) t = t.Substring(0, 200);
                log.Add("  (" + exe + " rc=" + rc + ") " + t);
            }
            return rc;
        }

        static void Ok(List<string> log, string s) { log.Add("✓ " + s); }
        static void Bad(List<string> log, string s) { log.Add("✗ " + s); }
        static void Info(List<string> log, string s) { log.Add("• " + s); }

        // ================================================================ dispatcher
        public void Execute(Finding f, bool permanent, bool block)
        {
            List<string> log = new List<string>();
            int fails = 0, oks = 0;
            try
            {
                switch (f.Kind)
                {
                    case Kind.Service: DoService(f, log); break;
                    case Kind.Task: DoTask(f, log); break;
                    case Kind.RunValue: DoRunValue(f, log); break;
                    case Kind.StartupFile:
                        {
                            string p = f.Get("Path");
                            if (p.Length > 0) HandleFile(p, permanent, block, true, log);
                            break;
                        }
                    case Kind.Wmi: DoWmi(f, log); break;
                    case Kind.Driver: DoDriver(f, permanent, block, log); break;
                    case Kind.Process: DoProcess(f, log); break;
                    case Kind.File: HandleFile(f.Path, permanent, block, f.Get("AllowSystem") == "1", log); break;
                    case Kind.DefenderRealtime: DoDefender(log); break;
                    default: Info(log, "รายการนี้เป็นข้อมูลเท่านั้น ต้องตรวจและแก้ด้วยตนเอง"); break;
                }

                // ไฟล์ที่เกี่ยวข้อง (ตัวโปรแกรม / สคริปต์ปลายทาง)
                if (f.Kind != Kind.File && f.Kind != Kind.Driver && f.Kind != Kind.DefenderRealtime && f.Kind != Kind.ReportOnly && f.Kind != Kind.StartupFile)
                {
                    List<string> files = new List<string>(f.Files);
                    if (!string.IsNullOrEmpty(f.Path) && !Util.IsInterpreter(f.Path) && !Util.IsUnderWindows(f.Path) && !files.Contains(f.Path, StringComparer.OrdinalIgnoreCase))
                        files.Add(f.Path);
                    foreach (string p in files.Distinct(StringComparer.OrdinalIgnoreCase))
                        HandleFile(p, permanent, block, false, log);
                }
                else if (f.Kind == Kind.StartupFile)
                {
                    foreach (string p in f.Files.Distinct(StringComparer.OrdinalIgnoreCase))
                    {
                        if (!string.Equals(p, f.Get("Path"), StringComparison.OrdinalIgnoreCase)) HandleFile(p, permanent, block, false, log);
                    }
                }
            }
            catch (Exception ex)
            {
                Bad(log, "เกิดข้อผิดพลาด: " + ex.Message);
            }

            foreach (string l in log)
            {
                if (l.StartsWith("✗")) fails++;
                else if (l.StartsWith("✓")) oks++;
            }
            f.Log.AddRange(log);
            if (fails == 0 && oks > 0)
            {
                f.Status = f.Kind == Kind.DefenderRealtime ? "เปิดแล้ว" : (permanent ? "ลบแล้ว" : "กักกันแล้ว");
                f.Done = true;
            }
            else if (oks > 0) f.Status = "ทำได้บางส่วน";
            else f.Status = "ไม่สำเร็จ";
            WriteSessionLog(f);
        }

        void WriteSessionLog(Finding f)
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + f.LevelText + " | " + f.Category + " | " + f.Name + " => " + f.Status);
                foreach (string l in f.Log) sb.AppendLine("    " + l);
                File.AppendAllText(Path.Combine(SessionDir, "actions.log"), sb.ToString(), new UTF8Encoding(true));
            }
            catch { }
        }

        // ================================================================ handlers
        void DoService(Finding f, List<string> log)
        {
            string name = f.Get("Name");
            if (name.Length == 0) { Bad(log, "ไม่รู้ชื่อ service"); return; }
            string backup = Path.Combine(SessionDir, "service_" + Util.SafeName(name) + ".reg");
            if (Cmd("reg.exe", "export \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + name + "\" \"" + backup + "\" /y", log, 30000) == 0)
                Info(log, "สำรองค่า service ไว้ที่ " + backup);
            if (Cmd("sc.exe", "config \"" + name + "\" start= disabled", log, 30000) == 0) Ok(log, "ปิดการเริ่มอัตโนมัติของ service " + name);
            else Bad(log, "ตั้ง service เป็น Disabled ไม่ได้");
            StopService(name, f, log);
            if (Cmd("sc.exe", "delete \"" + name + "\"", log, 30000) == 0) Ok(log, "ลบ service " + name + " ออกจากระบบ");
            else Bad(log, "ลบ service ไม่ได้ (ยังคงถูกปิดไว้)");
        }

        void StopService(string name, Finding f, List<string> log)
        {
            try
            {
                using (ServiceController sc = new ServiceController(name))
                {
                    if (sc.Status == ServiceControllerStatus.Stopped) { Info(log, "service หยุดอยู่แล้ว"); return; }
                    try { sc.Stop(); } catch { }
                    try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); } catch { }
                    sc.Refresh();
                    if (sc.Status == ServiceControllerStatus.Stopped) { Ok(log, "หยุด service แล้ว"); return; }
                }
            }
            catch (Exception ex) { Info(log, "หยุด service: " + ex.Message); }

            int pid;
            if (f.Get("Own") == "1" && int.TryParse(f.Get("Pid"), out pid) && pid > 4 && !Util.IsUnderWindows(f.Path))
            {
                if (KillPid(pid, log)) Ok(log, "บังคับปิด process ของ service (PID " + pid + ")");
            }
            else Bad(log, "หยุด service ไม่ได้ (ไม่บังคับปิดเพราะใช้ process ร่วมกับบริการระบบ)");
        }

        void DoTask(Finding f, List<string> log)
        {
            string tp = f.Get("TaskPath");
            string file = f.Get("File");
            if (tp.Length == 0) { Bad(log, "ไม่รู้ชื่อ task"); return; }
            try
            {
                if (File.Exists(file))
                {
                    string b = Path.Combine(SessionDir, "task_" + Util.SafeName(tp) + ".xml");
                    File.Copy(file, b, true);
                    Info(log, "สำรอง task ไว้ที่ " + b + " (กู้คืน: schtasks /create /tn \"" + tp + "\" /xml \"" + b + "\")");
                }
            }
            catch (Exception ex) { Info(log, "สำรอง task ไม่ได้: " + ex.Message); }
            Cmd("schtasks.exe", "/End /TN \"" + tp + "\"", null, 30000);
            if (Cmd("schtasks.exe", "/Delete /TN \"" + tp + "\" /F", log, 30000) == 0) Ok(log, "ลบ Scheduled Task " + tp);
            else
            {
                if (Cmd("schtasks.exe", "/Change /TN \"" + tp + "\" /DISABLE", log, 30000) == 0) Ok(log, "ลบไม่ได้ จึงปิดใช้งาน task " + tp + " แทน");
                else Bad(log, "ลบ/ปิด Scheduled Task ไม่ได้");
            }
        }

        void DoRunValue(Finding f, List<string> log)
        {
            string hive = f.Get("Hive"), sub = f.Get("SubKey"), val = f.Get("Value");
            string full = (hive == "HKLM" ? "HKLM\\" : "HKU\\") + sub;
            string backup = Path.Combine(SessionDir, "run_" + Util.SafeName(sub + "_" + val) + ".reg");
            if (Cmd("reg.exe", "export \"" + full + "\" \"" + backup + "\" /y", log, 30000) == 0) Info(log, "สำรอง registry ไว้ที่ " + backup);
            try
            {
                using (RegistryKey b = RegistryKey.OpenBaseKey(hive == "HKLM" ? RegistryHive.LocalMachine : RegistryHive.Users, RegistryView.Registry64))
                using (RegistryKey k = b.OpenSubKey(sub, true))
                {
                    if (k == null) { Info(log, "ไม่พบ key แล้ว"); return; }
                    if (k.GetValue(val) == null) { Ok(log, "ค่านี้ถูกลบไปแล้ว"); return; }
                    k.DeleteValue(val, false);
                    Ok(log, "ลบค่า autorun '" + val + "' ออกจาก " + full);
                }
            }
            catch (Exception ex) { Bad(log, "ลบค่า registry ไม่ได้: " + ex.Message); }
        }

        void DoWmi(Finding f, List<string> log)
        {
            string cls = f.Get("Class"), name = f.Get("Name");
            ManagementScope sc = new ManagementScope(@"\\.\root\subscription");
            sc.Connect();
            StringBuilder mof = new StringBuilder();
            mof.AppendLine("#pragma namespace(\"\\\\\\\\.\\\\root\\\\subscription\")");
            List<ManagementObject> toDelete = new List<ManagementObject>();
            List<string> filterPaths = new List<string>();
            string esc = name.Replace("\\", "\\\\").Replace("'", "\\'");
            using (ManagementObjectSearcher s = new ManagementObjectSearcher(sc, new ObjectQuery("SELECT * FROM __FilterToConsumerBinding")))
            {
                foreach (ManagementObject b in s.Get())
                {
                    string cons = Util.Str(b["Consumer"]);
                    if (cons.IndexOf(cls, StringComparison.OrdinalIgnoreCase) >= 0 && cons.IndexOf("\"" + name + "\"", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        toDelete.Add(b);
                        filterPaths.Add(Util.Str(b["Filter"]));
                    }
                }
            }
            ManagementObject consumer = null;
            using (ManagementObjectSearcher s = new ManagementObjectSearcher(sc, new ObjectQuery("SELECT * FROM " + cls + " WHERE Name='" + esc + "'")))
            {
                foreach (ManagementObject c in s.Get()) { consumer = c; break; }
            }
            List<ManagementObject> filters = new List<ManagementObject>();
            foreach (string fp in filterPaths.Distinct())
            {
                try
                {
                    ManagementObject fo = new ManagementObject(sc, new ManagementPath(fp), null);
                    fo.Get();
                    filters.Add(fo);
                }
                catch { }
            }
            try
            {
                foreach (ManagementObject fo in filters) mof.AppendLine(fo.GetText(TextFormat.Mof));
                if (consumer != null) mof.AppendLine(consumer.GetText(TextFormat.Mof));
                foreach (ManagementObject b in toDelete) mof.AppendLine(b.GetText(TextFormat.Mof));
                string bp = Path.Combine(SessionDir, "wmi_" + Util.SafeName(name) + ".mof");
                File.WriteAllText(bp, mof.ToString(), new UTF8Encoding(true));
                Info(log, "สำรอง WMI ไว้ที่ " + bp + " (กู้คืน: mofcomp)");
            }
            catch (Exception ex) { Info(log, "สำรอง WMI ไม่ได้: " + ex.Message); }

            foreach (ManagementObject b in toDelete)
            {
                try { b.Delete(); Ok(log, "ลบ WMI binding"); }
                catch (Exception ex) { Bad(log, "ลบ WMI binding ไม่ได้: " + ex.Message); }
            }
            foreach (ManagementObject fo in filters)
            {
                try { fo.Delete(); Ok(log, "ลบ WMI filter " + Util.Str(fo["Name"])); }
                catch (Exception ex) { Bad(log, "ลบ WMI filter ไม่ได้: " + ex.Message); }
            }
            if (consumer != null)
            {
                try { consumer.Delete(); Ok(log, "ลบ WMI consumer " + name); }
                catch (Exception ex) { Bad(log, "ลบ WMI consumer ไม่ได้: " + ex.Message); }
            }
            else Ok(log, "ไม่พบ WMI consumer แล้ว");
        }

        void DoDriver(Finding f, bool permanent, bool block, List<string> log)
        {
            string name = f.Get("Name");
            string backup = Path.Combine(SessionDir, "driver_" + Util.SafeName(name) + ".reg");
            if (Cmd("reg.exe", "export \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + name + "\" \"" + backup + "\" /y", log, 30000) == 0)
                Info(log, "สำรองค่า driver ไว้ที่ " + backup);
            if (Cmd("sc.exe", "config \"" + name + "\" start= disabled", log, 30000) == 0) Ok(log, "ตั้ง driver " + name + " เป็น Disabled (จะไม่ถูกโหลดอีก)");
            else Bad(log, "ตั้ง driver เป็น Disabled ไม่ได้");

            bool running = false;
            try
            {
                using (ServiceController sc = new ServiceController(name))
                {
                    if (sc.Status != ServiceControllerStatus.Stopped)
                    {
                        try { sc.Stop(); sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10)); } catch { }
                        sc.Refresh();
                        running = sc.Status != ServiceControllerStatus.Stopped;
                    }
                }
            }
            catch { }

            if (running)
            {
                Info(log, "driver ยังทำงานอยู่ในหน่วยความจำ (หยุดไม่ได้โดยไม่รีบูต) แต่ถูกปิดไว้แล้ว จะไม่ทำงานอีกหลังการรีบูตครั้งหน้าตามรอบปกติ");
                return;
            }
            if (Cmd("sc.exe", "delete \"" + name + "\"", log, 30000) == 0) Ok(log, "ลบ driver service " + name);
            if (!string.IsNullOrEmpty(f.Path)) HandleFile(f.Path, permanent, block, true, log);
        }

        void DoProcess(Finding f, List<string> log)
        {
            int pid;
            if (!int.TryParse(f.Get("Pid"), out pid)) { Bad(log, "ไม่รู้ PID"); return; }
            string exe = f.Path ?? "";
            string fn = "";
            try { fn = Path.GetFileName(exe); } catch { }
            if (Critical.Contains(fn) && Util.IsUnderWindows(exe)) { Bad(log, "ไม่ปิด process ระบบที่สำคัญ (" + fn + ")"); return; }
            if (KillPid(pid, log)) Ok(log, "ปิด process PID " + pid);
        }

        void DoDefender(List<string> log)
        {
            string o;
            int rc = Util.Run(Path.Combine(Sys32, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Set-MpPreference -DisableRealtimeMonitoring $false; (Get-MpComputerStatus).RealTimeProtectionEnabled\"",
                60000, out o);
            if (rc == 0 && o.IndexOf("True", StringComparison.OrdinalIgnoreCase) >= 0) Ok(log, "เปิด Real-time protection ของ Windows Defender แล้ว");
            else Bad(log, "เปิด Real-time protection ไม่สำเร็จ (อาจถูก Group Policy บังคับปิด): " + Util.Shorten((o ?? "").Trim(), 200));
        }

        // ================================================================ process kill
        static bool KillPid(int pid, List<string> log)
        {
            if (pid <= 4 || pid == Process.GetCurrentProcess().Id) return false;
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    if (Critical.Contains(p.ProcessName + ".exe")) { Bad(log, "ไม่ปิด process ระบบ " + p.ProcessName); return false; }
                    p.Kill();
                    p.WaitForExit(5000);
                    return true;
                }
            }
            catch (ArgumentException) { Info(log, "process PID " + pid + " ปิดไปแล้ว"); return true; }
            catch (Exception ex)
            {
                if (Cmd("taskkill.exe", "/PID " + pid + " /T /F", log, 15000) == 0) return true;
                Bad(log, "ปิด process PID " + pid + " ไม่ได้: " + ex.Message);
                return false;
            }
        }

        static void KillByPath(string path, List<string> log)
        {
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process"))
                {
                    foreach (ManagementBaseObject mo in s.Get())
                    {
                        int pid;
                        if (!int.TryParse(Util.Str(mo["ProcessId"]), out pid) || pid <= 4) continue;
                        string exe = Util.Str(mo["ExecutablePath"]);
                        string cmd = Util.Str(mo["CommandLine"]);
                        bool hit = string.Equals(exe, path, StringComparison.OrdinalIgnoreCase)
                                   || (Util.IsInterpreter(exe) && cmd.IndexOf(path, StringComparison.OrdinalIgnoreCase) >= 0);
                        if (hit && KillPid(pid, log)) Ok(log, "ปิด process ที่ใช้ไฟล์นี้ " + Util.Str(mo["Name"]) + " (PID " + pid + ")");
                    }
                }
            }
            catch { }
        }

        // ================================================================ files
        public bool HandleFile(string path, bool permanent, bool block, bool allowSystem, List<string> log)
        {
            if (string.IsNullOrEmpty(path)) return false;
            if (string.Equals(path, Util.SelfPath, StringComparison.OrdinalIgnoreCase) || Util.IsUnder(path, Util.AppRoot))
            {
                Info(log, "ข้ามไฟล์ของโปรแกรมนี้เอง");
                return false;
            }
            if (Util.IsUnderWindows(path) && !Util.IsRisky(path) && !allowSystem)
            {
                Info(log, "ไม่แตะไฟล์ในโฟลเดอร์ Windows: " + path);
                return false;
            }
            if (Directory.Exists(path)) { Info(log, "เป็นโฟลเดอร์ ข้าม: " + path); return false; }
            if (!File.Exists(path))
            {
                Ok(log, "ไม่พบไฟล์แล้ว: " + path);
                if (block) LockPath(path, log);
                return true;
            }

            KillByPath(path, log);
            string sha = Util.Sha256(path);
            try { File.SetAttributes(path, FileAttributes.Normal); } catch { }

            string stored = "";
            try
            {
                if (permanent)
                {
                    File.Delete(path);
                    Ok(log, "ลบไฟล์ถาวร: " + path + " (SHA256 " + sha + ")");
                }
                else
                {
                    Directory.CreateDirectory(QuarantineDir);
                    string tag = sha.Length >= 12 ? sha.Substring(0, 12) : Guid.NewGuid().ToString("N").Substring(0, 12);
                    stored = Path.Combine(QuarantineDir, tag + "_" + Util.SafeName(Path.GetFileName(path)) + ".quar");
                    if (File.Exists(stored)) stored = Path.Combine(QuarantineDir, tag + "_" + Guid.NewGuid().ToString("N").Substring(0, 6) + "_" + Util.SafeName(Path.GetFileName(path)) + ".quar");
                    File.Move(path, stored);
                    Ok(log, "ย้ายไฟล์เข้าที่กักกัน: " + path);
                }
            }
            catch (Exception ex)
            {
                Bad(log, "จัดการไฟล์ไม่ได้ (อาจถูกใช้งานอยู่): " + path + " — " + ex.Message);
                return false;
            }

            string rule = "";
            if (block)
            {
                LockPath(path, log);
                if (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".scr", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".com", StringComparison.OrdinalIgnoreCase))
                {
                    rule = "HuntBlock-" + (sha.Length >= 12 ? sha.Substring(0, 12) : Util.SafeName(Path.GetFileName(path)));
                    int a = Cmd("netsh.exe", "advfirewall firewall add rule name=\"" + rule + "\" dir=out action=block program=\"" + path + "\" enable=yes", log, 30000);
                    int b = Cmd("netsh.exe", "advfirewall firewall add rule name=\"" + rule + "\" dir=in action=block program=\"" + path + "\" enable=yes", log, 30000);
                    if (a == 0 && b == 0) Ok(log, "เพิ่ม Firewall rule " + rule + " บล็อกโปรแกรมนี้ทั้งเข้าและออก");
                    else Bad(log, "เพิ่ม Firewall rule ไม่สำเร็จ");
                }
            }

            if (!permanent)
            {
                QuarantineEntry q = new QuarantineEntry();
                q.Time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                q.Original = path;
                q.Stored = stored;
                q.Sha256 = sha;
                q.FirewallRule = rule;
                AppendManifest(q);
            }
            return true;
        }

        /// <summary>สร้างไฟล์ว่างที่ path เดิมแล้วล็อกสิทธิ์ ไม่ให้ใครเขียน/ลบ/รันไฟล์นี้ได้อีก</summary>
        static void LockPath(string path, List<string> log)
        {
            try
            {
                string dir = Path.GetDirectoryName(path);
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                if (!File.Exists(path)) File.WriteAllBytes(path, new byte[0]);
                int rc = Cmd("icacls.exe", "\"" + path + "\" /inheritance:r /grant:r *S-1-5-18:(R) *S-1-5-32-544:(R) /deny *S-1-1-0:(W,D,X)", log, 30000);
                if (rc == 0) Ok(log, "ล็อก path ไว้ ไม่ให้สร้างไฟล์นี้ซ้ำ: " + path);
                else Bad(log, "ล็อก path ไม่สำเร็จ: " + path);
            }
            catch (Exception ex) { Bad(log, "ล็อก path ไม่สำเร็จ: " + ex.Message); }
        }

        // ================================================================ manifest / restore
        static void AppendManifest(QuarantineEntry q)
        {
            lock (manifestLock)
            {
                Directory.CreateDirectory(Util.QuarantineRoot);
                string line = string.Join("\t", new[] { q.Time, q.Original, q.Stored, q.Sha256, q.FirewallRule }) + "\r\n";
                File.AppendAllText(Util.ManifestPath, line, new UTF8Encoding(false));
            }
        }

        public static List<QuarantineEntry> ReadManifest()
        {
            List<QuarantineEntry> res = new List<QuarantineEntry>();
            lock (manifestLock)
            {
                if (!File.Exists(Util.ManifestPath)) return res;
                foreach (string line in File.ReadAllLines(Util.ManifestPath, Encoding.UTF8))
                {
                    string[] c = line.Split('\t');
                    if (c.Length < 4) continue;
                    QuarantineEntry q = new QuarantineEntry();
                    q.Time = c[0];
                    q.Original = c[1];
                    q.Stored = c[2];
                    q.Sha256 = c[3];
                    q.FirewallRule = c.Length > 4 ? c[4] : "";
                    res.Add(q);
                }
            }
            return res;
        }

        static void RewriteManifest(List<QuarantineEntry> list)
        {
            lock (manifestLock)
            {
                StringBuilder sb = new StringBuilder();
                foreach (QuarantineEntry q in list)
                    sb.Append(string.Join("\t", new[] { q.Time, q.Original, q.Stored, q.Sha256, q.FirewallRule })).Append("\r\n");
                File.WriteAllText(Util.ManifestPath, sb.ToString(), new UTF8Encoding(false));
            }
        }

        static bool SameEntry(QuarantineEntry a, QuarantineEntry b)
        {
            return a.Stored == b.Stored && a.Original == b.Original && a.Time == b.Time;
        }

        public static bool Restore(QuarantineEntry q, List<string> log)
        {
            if (!File.Exists(q.Stored)) { Bad(log, "ไม่พบไฟล์ในที่กักกัน: " + q.Stored); return false; }
            try
            {
                if (File.Exists(q.Original))
                {
                    if (Cmd("icacls.exe", "\"" + q.Original + "\" /reset", log, 30000) != 0)
                    {
                        Cmd("takeown.exe", "/F \"" + q.Original + "\" /A", log, 30000);
                        Cmd("icacls.exe", "\"" + q.Original + "\" /reset", log, 30000);
                    }
                    FileInfo fi = new FileInfo(q.Original);
                    if (fi.Length == 0)
                    {
                        File.SetAttributes(q.Original, FileAttributes.Normal);
                        File.Delete(q.Original);
                    }
                    else
                    {
                        Bad(log, "มีไฟล์อื่นอยู่ที่ path เดิมแล้ว ไม่เขียนทับ: " + q.Original);
                        return false;
                    }
                }
                string dir = Path.GetDirectoryName(q.Original);
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                File.Move(q.Stored, q.Original);
                Ok(log, "กู้คืนไฟล์กลับไปที่ " + q.Original);
            }
            catch (Exception ex)
            {
                Bad(log, "กู้คืนไม่ได้: " + ex.Message);
                return false;
            }
            if (!string.IsNullOrEmpty(q.FirewallRule))
            {
                if (Cmd("netsh.exe", "advfirewall firewall delete rule name=\"" + q.FirewallRule + "\"", log, 30000) == 0)
                    Ok(log, "ลบ Firewall rule " + q.FirewallRule);
            }
            RemoveFromManifest(q);
            return true;
        }

        public static bool DeleteQuarantined(QuarantineEntry q, List<string> log)
        {
            try
            {
                if (File.Exists(q.Stored))
                {
                    File.SetAttributes(q.Stored, FileAttributes.Normal);
                    File.Delete(q.Stored);
                }
                Ok(log, "ลบไฟล์ในที่กักกันถาวร: " + Path.GetFileName(q.Stored));
                RemoveFromManifest(q);
                return true;
            }
            catch (Exception ex)
            {
                Bad(log, "ลบไม่ได้: " + ex.Message);
                return false;
            }
        }

        static void RemoveFromManifest(QuarantineEntry q)
        {
            List<QuarantineEntry> all = ReadManifest();
            all.RemoveAll(x => SameEntry(x, q));
            RewriteManifest(all);
        }
    }
}
