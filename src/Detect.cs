using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace HuntPersistence
{
    /// <summary>กฎตรวจจับจากเนื้อหาคำสั่ง / สคริปต์ / ไฟล์เว็บ</summary>
    public static class Detect
    {
        const RegexOptions RO = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;

        class Rule
        {
            public string Label;
            public Regex Rx;
            public Rule(string label, string pattern)
            {
                Label = label;
                Rx = new Regex(pattern, RO);
            }
        }

        public static readonly HashSet<string> ScriptExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd" };

        public static readonly HashSet<string> WebExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".aspx", ".ashx", ".asmx", ".asax", ".ascx", ".asp", ".cer", ".cdx", ".php", ".phtml", ".php5", ".jsp", ".jspx", ".cshtml", ".vbhtml" };

        public static readonly HashSet<string> ExeExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".exe", ".dll", ".scr", ".com", ".sys", ".cpl", ".ocx", ".pif" };

        public static readonly HashSet<string> MasqueradeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe",
              "explorer.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "lsm.exe" };

        public static readonly Regex MinerName = new Regex(
            @"^((xmrig|xmr-stak|xmrstak|nheqminer|ccminer|cpuminer|minerd|nanominer|t-rex|lolminer|phoenixminer|nbminer|srbminer|teamredminer|gminer|ethminer|bminer)[\w\.-]*|[\w\.-]*(miner|xmr)[\w\.-]*)\.(exe|dll)$", RO);

        /// <summary>อาร์กิวเมนต์ / โดเมนที่โปรแกรมขุดเหรียญใช้</summary>
        public static readonly Regex MinerCmd = new Regex(
            @"stratum\+(tcp|ssl|tls)|--donate-level|--cpu-max-threads-hint|--max-cpu-usage|--coin[= ]+(monero|xmr|btc)|(\s-a|--algo)[= ]+(rx/|cn/|randomx|cryptonight|sha256)|\s-o\s+[\w\.-]+:\d{3,5}\b[^\r\n]*\s-u\s|nicehash|minexmr|supportxmr|moneroocean|2miners|f2pool|nanopool|hashvault|c3pool|unmineable|herominers|xmrpool|mining[\w-]*\.(com|net|org)", RO);

        /// <summary>พอร์ตปลายทางที่ mining pool นิยมใช้</summary>
        public static readonly HashSet<int> PoolPorts = new HashSet<int>
            { 3333, 3334, 3335, 3336, 3357, 4444, 5555, 5556, 6666, 7777, 8333, 9999, 10128, 10300, 13333, 14433, 14444, 17777, 20580, 45560, 45700 };

        /// <summary>รูปแบบอันตรายในบรรทัดคำสั่งของ service / task / autorun / process</summary>
        public static readonly Regex BadCmd = new Regex(
            @"(\s-(e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|FromBase64String|DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Invoke-RestMethod|Invoke-Expression|\biex\b|Net\.WebClient|Start-BitsTransfer|bitsadmin(\.exe)?\s.*/transfer|certutil(\.exe)?\s.*-(urlcache|decode)|mshta(\.exe)?\s+(https?|vbscript|javascript):|regsvr32(\.exe)?\s.*(/i:https?|scrobj)|rundll32(\.exe)?\s.*javascript:|Add-MpPreference\s+-Exclusion|Set-MpPreference\s+-Disable|stratum\+(tcp|ssl|tls)|--donate-level)", RO);

        static readonly Rule[] ScriptStrongRules =
        {
            new Rule("คำสั่ง PowerShell แบบเข้ารหัส (-EncodedCommand)", @"\s-(e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{40,}"),
            new Rule("ถอดรหัส Base64 แล้วรันโค้ดทันที",
                @"(Invoke-Expression|\biex\b)\s*\(?[^\r\n]{0,120}FromBase64String\s*\(|FromBase64String\s*\([^\r\n]{0,300}(\]::Load\s*\(|\|\s*(iex|Invoke-Expression)\b)"),
            new Rule("ดาวน์โหลดโค้ดจากอินเทอร์เน็ตแล้วรันทันที",
                @"(\biex\b|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object\s+(System\.)?Net\.WebClient\)?\s*\.\s*Download(String|Data)|\(?\s*(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b)|(DownloadString|Invoke-WebRequest|\biwr\b|\birm\b|Invoke-RestMethod)\b[^\r\n]{0,200}\|\s*(iex|Invoke-Expression)\b"),
            new Rule("เกี่ยวกับโปรแกรมขุดเหรียญคริปโต (ทำให้ CPU สูง)",
                @"stratum\+(tcp|ssl|tls)://|--donate-level|\bxmrig\b|cryptonight|minexmr|supportxmr|moneroocean|nicehash"),
            new Rule("พยายามปิด AMSI (หลบการสแกน)", @"AmsiUtils|amsiInitFailed|AmsiScanBuffer"),
            new Rule("เครื่องมือขโมยรหัสผ่าน (Mimikatz)", @"Invoke-Mimikatz|sekurlsa::|lsadump::|kerberos::golden"),
            new Rule("แก้ค่า Defender ให้ยกเว้น/ปิดการป้องกัน",
                @"Add-MpPreference\s+-Exclusion(Path|Process|Extension)\s|Set-MpPreference\s+-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s+(\$true|1)\b"),
            new Rule("ลบ shadow copy / backup / log (พฤติกรรม ransomware)",
                @"vssadmin(\.exe)?\s+delete\s+shadows|wbadmin(\.exe)?\s+delete\s+catalog|bcdedit(\.exe)?\s+/set\s+\S+\s+recoveryenabled\s+no|wevtutil(\.exe)?\s+cl\s"),
            new Rule("ใช้โปรแกรมของ Windows ดาวน์โหลด/รันโค้ดจากเน็ต (LOLBin)",
                @"certutil(\.exe)?\s+[^\r\n]*-urlcache[^\r\n]*https?://|bitsadmin(\.exe)?\s+[^\r\n]*/transfer[^\r\n]*https?://|mshta(\.exe)?\s+(https?|vbscript|javascript):|regsvr32(\.exe)?\s+[^\r\n]*/i:https?://")
        };

        static readonly Rule[] ScriptWeakRules =
        {
            new Rule("ซ่อนหน้าต่าง", @"\s-w(indowstyle)?\s+h(idden)?\b"),
            new Rule("-NoProfile", @"\s-nop\b|\s-noprofile\b"),
            new Rule("ข้าม ExecutionPolicy", @"-ep\s+bypass|-executionpolicy\s+bypass"),
            new Rule("ดาวน์โหลดไฟล์", @"DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|Start-BitsTransfer|MSXML2\.XMLHTTP|WinHttp\.WinHttpRequest"),
            new Rule("Base64", @"FromBase64String|\[Convert\]::ToBase64String"),
            new Rule("รันข้อความเป็นโค้ด", @"\biex\b|Invoke-Expression"),
            new Rule("สร้าง Scheduled Task", @"schtasks(\.exe)?\s+/create|Register-ScheduledTask"),
            new Rule("เพิ่ม Autorun", @"\\CurrentVersion\\Run(Once)?\b"),
            new Rule("สร้าง Service", @"New-Service\b|\bsc(\.exe)?\s+create\b"),
            new Rule("สั่งรัน process ผ่าน WMI", @"wmic(\.exe)?\s+[^\r\n]*process\s+call\s+create"),
            new Rule("สร้าง user / เพิ่ม admin", @"net1?(\.exe)?\s+user\s+\S+\s+\S+\s+/add|net1?(\.exe)?\s+localgroup\s+administrators\s+\S+\s+/add"),
            new Rule("เขียนไฟล์ด้วย ADODB.Stream", @"ADODB\.Stream")
        };

        static readonly Rule[] WebStrongRules =
        {
            new Rule("eval(Request...) รันโค้ดจากคำขอเว็บ", @"eval\s*\(\s*Request"),
            new Rule("รูปแบบ China Chopper", @"Request\.Item\s*\[[^\]]*\]\s*,\s*""unsafe"""),
            new Rule("Execute(Request) แบบ ASP", @"Execute(Global)?\s*\(?\s*Request"),
            new Rule("โหลด assembly จาก Base64/คำขอเว็บ", @"Assembly\.Load\s*\(\s*(System\.)?Convert\.FromBase64String|\]::Load\s*\(\s*(System\.)?Convert\.FromBase64String|Assembly\.Load\s*\([^)]*Request"),
            new Rule("รูปแบบ Behinder/Godzilla (CreateInstance)", @"CreateInstance\s*\(\s*""U""\s*\)"),
            new Rule("สั่งรันโปรแกรมจากค่าที่ส่งมากับคำขอเว็บ", @"Process\.Start\s*\([^;]{0,200}Request|StartInfo\.Arguments\s*=\s*[^;]{0,100}Request"),
            new Rule("เรียก cmd/powershell จากค่าคำขอเว็บ", @"[""'](cmd|cmd\.exe|powershell|powershell\.exe)[""'][^\r\n]{0,200}Request|Request[^\r\n]{0,200}[""'](cmd|cmd\.exe|powershell|powershell\.exe)[""']"),
            new Rule("PHP รันคำสั่งจากค่าคำขอ", @"(eval|assert|system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*(@?\$_(GET|POST|REQUEST|COOKIE|SERVER)|base64_decode|gzinflate|str_rot13)"),
            new Rule("PHP preg_replace /e", @"preg_replace\s*\(\s*[""'][^""']*/e[""']"),
            new Rule("JSP รันคำสั่งจากค่าคำขอ", @"Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter"),
            new Rule("ชื่อ webshell / เครื่องมือเจาะที่รู้จัก", @"AspxSpy|Behinder|rebeyond|Godzilla|AntSword|reGeorg|Neo-reGeorg|\btunna\b|\bchopper\b|p0wny|b374k|c99shell|r57shell|\bWSO\s+\d")
        };

        static readonly Rule[] WebMediumRules =
        {
            new Rule("มีการสั่งรันโปรแกรม (Process.Start / WScript.Shell)", @"Process\.Start|ProcessStartInfo|WScript\.Shell|Shell\.Application"),
            new Rule("ถอดรหัส/เข้ารหัสข้อมูลจากคำขอ", @"FromBase64String|RijndaelManaged|CreateDecryptor|base64_decode"),
            new Rule("อ่าน/เขียนไฟล์ระบบจากหน้าเว็บ", @"File\.WriteAll(Bytes|Text)|SaveAs\s*\(|fwrite\s*\(|file_put_contents")
        };

        static List<string> Hits(Rule[] rules, string text)
        {
            List<string> res = new List<string>();
            if (string.IsNullOrEmpty(text)) return res;
            foreach (Rule r in rules)
            {
                try
                {
                    if (r.Rx.IsMatch(text)) res.Add(r.Label);
                }
                catch { }
            }
            return res;
        }

        public static List<string> ScriptStrong(string text) { return Hits(ScriptStrongRules, text); }

        public static List<string> ScriptWeak(string text) { return Hits(ScriptWeakRules, text); }

        public static List<string> WebStrong(string text)
        {
            List<string> res = Hits(WebStrongRules, text);
            // WScript.Shell / cmd.exe ร่วมกับค่าที่มาจากคำขอเว็บในไฟล์เดียวกัน
            if (res.Count == 0 && text != null &&
                Regex.IsMatch(text, @"WScript\.Shell|Shell\.Application", RegexOptions.IgnoreCase) &&
                Regex.IsMatch(text, @"Request(\.Form|\.QueryString|\.Item)?\s*[\(\[]", RegexOptions.IgnoreCase))
            {
                res.Add("สั่ง WScript.Shell ร่วมกับค่าที่มาจากคำขอเว็บ");
            }
            return res;
        }

        public static List<string> WebMedium(string text)
        {
            List<string> hits = Hits(WebMediumRules, text);
            // นับเป็นน่าสงสัยเฉพาะเมื่อมีการอ่านค่าจากคำขอเว็บด้วย
            if (hits.Count > 0 && text != null &&
                Regex.IsMatch(text, @"Request(\.Form|\.QueryString|\.Item|\.Files)?\s*[\(\[\.]|\$_(GET|POST|REQUEST)|request\.getParameter", RegexOptions.IgnoreCase))
            {
                return hits;
            }
            return new List<string>();
        }

        public static bool MinerConfig(string text)
        {
            return text != null && Regex.IsMatch(text, @"stratum\+(tcp|ssl|tls)://|""donate-level""|""randomx""|\bxmrig\b", RegexOptions.IgnoreCase);
        }

        public static bool IsScriptFile(string path)
        {
            try { return ScriptExt.Contains(Path.GetExtension(path)); }
            catch { return false; }
        }
    }
}
