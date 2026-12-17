using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace HuntPersistence
{
    public static class Util
    {
        public static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
        public static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).TrimEnd('\\');
        public static readonly string AppRoot = System.IO.Path.Combine(ProgramData, "HuntPersistence");
        public static readonly string QuarantineRoot = System.IO.Path.Combine(AppRoot, "Quarantine");
        public static readonly string ManifestPath = System.IO.Path.Combine(QuarantineRoot, "manifest.tsv");
        public static string SelfPath = "";

        const RegexOptions RO = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;

        // โฟลเดอร์ที่ผู้ใช้/มัลแวร์เขียนได้ง่าย (เสี่ยงสูง)
        static readonly Regex HotRx = new Regex(
            @"^[a-z]:\\(users\\[^\\]+\\(appdata|downloads)|users\\public|windows\\temp|temp|tmp|perflogs|\$recycle\.bin)\\", RO);

        // โฟลเดอร์ที่เสี่ยงรองลงมา
        static readonly Regex WarmRx = new Regex(
            @"^[a-z]:\\(users\\[^\\]+\\(desktop|documents|music|pictures|videos)|programdata|windows\\(tasks|debug|help|fonts)|inetpub\\wwwroot|intel|recovery)\\", RO);

        static readonly Regex InterpRx = new Regex(
            @"\\(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|pythonw?|node|wsl|bash|msiexec|installutil|regasm|regsvcs|msbuild|cmstp|forfiles)\.exe$", RO);

        static readonly Regex QuotedRx = new Regex("^\"([^\"]+)\"", RegexOptions.Compiled);

        static readonly Regex DrivePathRx = new Regex(
            @"^(\\\?\?\\)?(?<p>[A-Za-z]:\\.*?\.(exe|dll|sys|bat|cmd|ps1|vbs|js|com|scr|cpl|ocx|msi))(\s|$|,)", RO);

        static readonly Regex TargetRx = new Regex(
            @"[A-Za-z]:\\[^""',\s|<>]+\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|dll|exe|scr|msi)\b", RO);

        static string Norm(string p)
        {
            return p.TrimEnd('\\') + "\\";
        }

        public static bool IsHot(string p)
        {
            return !string.IsNullOrEmpty(p) && HotRx.IsMatch(Norm(p));
        }

        public static bool IsWarm(string p)
        {
            return !string.IsNullOrEmpty(p) && WarmRx.IsMatch(Norm(p));
        }

        public static bool IsRisky(string p)
        {
            return IsHot(p) || IsWarm(p);
        }

        public static bool IsInterpreter(string p)
        {
            return !string.IsNullOrEmpty(p) && InterpRx.IsMatch(p);
        }

        public static bool IsUnder(string path, string dir)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(dir)) return false;
            return path.StartsWith(dir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsUnderWindows(string p)
        {
            return IsUnder(p, WinDir);
        }

        public static bool IsUnderProgramFiles(string p)
        {
            return IsUnder(p, Environment.GetEnvironmentVariable("ProgramFiles"))
                || IsUnder(p, Environment.GetEnvironmentVariable("ProgramFiles(x86)"))
                || IsUnder(p, Environment.GetEnvironmentVariable("ProgramW6432"));
        }

        public static string ParseExe(string cmd)
        {
            if (string.IsNullOrWhiteSpace(cmd)) return null;
            string c = Environment.ExpandEnvironmentVariables(cmd.Trim());
            string p;
            Match m = QuotedRx.Match(c);
            if (m.Success)
            {
                p = m.Groups[1].Value;
            }
            else
            {
                m = DrivePathRx.Match(c);
                if (m.Success) p = m.Groups["p"].Value;
                else
                {
                    string[] parts = c.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    p = parts.Length > 0 ? parts[0] : null;
                }
            }
            return NormalizePath(p);
        }

        public static string NormalizePath(string p)
        {
            if (string.IsNullOrWhiteSpace(p)) return null;
            p = Environment.ExpandEnvironmentVariables(p.Trim().Trim('"'));
            if (p.StartsWith(@"\??\")) p = p.Substring(4);
            if (p.StartsWith(@"\\?\")) p = p.Substring(4);
            if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = WinDir + p.Substring(11);
            if (p.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) p = WinDir + "\\" + p;
            try
            {
                if (!System.IO.Path.IsPathRooted(p)) p = SearchPath(p);
            }
            catch
            {
                return null;
            }
            return p;
        }

        static string SearchPath(string name)
        {
            string n = name;
            try
            {
                if (string.IsNullOrEmpty(System.IO.Path.GetExtension(n))) n += ".exe";
            }
            catch
            {
                return name;
            }
            List<string> dirs = new List<string>();
            dirs.Add(System.IO.Path.Combine(WinDir, "System32"));
            dirs.Add(WinDir);
            string envPath = Environment.GetEnvironmentVariable("PATH") ?? "";
            dirs.AddRange(envPath.Split(';'));
            foreach (string d in dirs)
            {
                if (string.IsNullOrWhiteSpace(d)) continue;
                try
                {
                    string f = System.IO.Path.Combine(Environment.ExpandEnvironmentVariables(d.Trim()), n);
                    if (File.Exists(f)) return f;
                }
                catch { }
            }
            return name;
        }

        public static List<string> FindTargets(string cmd)
        {
            List<string> res = new List<string>();
            if (string.IsNullOrEmpty(cmd)) return res;
            foreach (Match m in TargetRx.Matches(Environment.ExpandEnvironmentVariables(cmd)))
            {
                if (!res.Contains(m.Value)) res.Add(m.Value);
            }
            return res;
        }

        public static bool WildMatch(string text, string pattern)
        {
            if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(pattern)) return false;
            string rx = "^" + Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
            try { return Regex.IsMatch(text, rx, RegexOptions.IgnoreCase); }
            catch { return false; }
        }

        public static int Run(string file, string args, int timeoutMs, out string output)
        {
            output = "";
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(file, args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                using (Process p = new Process())
                {
                    p.StartInfo = psi;
                    StringBuilder err = new StringBuilder();
                    p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data != null) lock (err) { err.AppendLine(e.Data); }
                    };
                    p.Start();
                    p.BeginErrorReadLine();
                    string o = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        output = o;
                        return -1;
                    }
                    p.WaitForExit();
                    lock (err) { output = o + err.ToString(); }
                    return p.ExitCode;
                }
            }
            catch (Exception ex)
            {
                output = ex.Message;
                return -2;
            }
        }

        public static string Sha256(string path)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (SHA256 sha = SHA256.Create())
                {
                    return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
                }
            }
            catch
            {
                return "";
            }
        }

        public static string SafeName(string s)
        {
            if (string.IsNullOrEmpty(s)) return "item";
            string r = Regex.Replace(s, @"[^\w\.-]", "_");
            return r.Length > 80 ? r.Substring(r.Length - 80) : r;
        }

        public static string ReadText(string path, long maxBytes)
        {
            try
            {
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists || fi.Length == 0 || fi.Length > maxBytes) return null;
                return File.ReadAllText(path);
            }
            catch
            {
                return null;
            }
        }

        public static string Shorten(string s, int max)
        {
            if (string.IsNullOrEmpty(s) || s.Length <= max) return s;
            return s.Substring(0, max / 2 - 2) + " ... " + s.Substring(s.Length - max / 2 + 3);
        }

        public static string Str(object o)
        {
            return o == null ? "" : o.ToString();
        }

        public static bool ResolveShortcut(string lnk, out string target, out string args)
        {
            target = "";
            args = "";
            object sh = null, sc = null;
            try
            {
                Type t = Type.GetTypeFromProgID("WScript.Shell");
                sh = Activator.CreateInstance(t);
                sc = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, sh, new object[] { lnk });
                Type st = sc.GetType();
                target = Convert.ToString(st.InvokeMember("TargetPath", BindingFlags.GetProperty, null, sc, null));
                args = Convert.ToString(st.InvokeMember("Arguments", BindingFlags.GetProperty, null, sc, null));
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (sc != null) Marshal.FinalReleaseComObject(sc); } catch { }
                try { if (sh != null) Marshal.FinalReleaseComObject(sh); } catch { }
            }
        }

        public static string SignerName(string subject)
        {
            if (string.IsNullOrEmpty(subject)) return "";
            Match m = Regex.Match(subject, "CN=(\"[^\"]+\"|[^,]+)");
            return m.Success ? m.Groups[1].Value.Trim('"') : subject;
        }
    }
}
