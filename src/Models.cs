using System;
using System.Collections.Generic;

namespace HuntPersistence
{
    public enum Level { Info = 0, Medium = 1, High = 2 }

    public enum Kind { ReportOnly, Service, Task, RunValue, StartupFile, Wmi, Driver, Process, File, DefenderRealtime }

    public class Finding
    {
        public Level Level;
        public string Category = "";
        public string Name = "";
        public string Reason = "";
        public string Command = "";
        public string Path = "";
        public string Signer = "";
        public Kind Kind = Kind.ReportOnly;
        public List<string> Files = new List<string>();
        public Dictionary<string, string> Data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public string Status = "ยังไม่ดำเนินการ";
        public List<string> Log = new List<string>();
        public bool Selected;
        public bool Done;

        public bool Actionable
        {
            get { return Kind != Kind.ReportOnly && !Done; }
        }

        public string Get(string key)
        {
            string v;
            return Data.TryGetValue(key, out v) ? (v ?? "") : "";
        }

        public string LevelText
        {
            get
            {
                if (Level == Level.High) return "อันตราย";
                if (Level == Level.Medium) return "ควรตรวจสอบ";
                return "ข้อมูล";
            }
        }
    }

    public class SigInfo
    {
        public bool Exists;
        public bool Valid;
        public bool Unknown;
        public string Status = "";
        public string Signer = "";

        public bool IsMicrosoft
        {
            get { return Valid && Signer.IndexOf("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase) >= 0; }
        }

        public bool Tampered
        {
            get { return Status == "HashMismatch"; }
        }
    }

    /// <summary>รายการ persistence / process ที่เก็บไว้ก่อนตรวจลายเซ็น</summary>
    public class RawEntry
    {
        public string Category = "";
        public string Name = "";
        public string Command = "";
        public string ExeOverride;
        public string Exe;
        public Kind Kind;
        public bool NeverTouch;
        public double Cpu = -1;
        public List<string> Targets = new List<string>();
        public Dictionary<string, string> Data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public string Get(string key)
        {
            string v;
            return Data.TryGetValue(key, out v) ? (v ?? "") : "";
        }
    }

    public class ScanOptions
    {
        public int RecentDays = 30;
    }

    public class QuarantineEntry
    {
        public string Time = "";
        public string Original = "";
        public string Stored = "";
        public string Sha256 = "";
        public string FirewallRule = "";
    }
}
