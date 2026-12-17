using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace HuntPersistence
{
    public static class ReportWriter
    {
        public static string Build(Scanner sc, List<Finding> findings)
        {
            StringBuilder sb = new StringBuilder();
            string line = new string('=', 78);
            string thin = new string('-', 78);
            int high = findings.Count(f => f.Level == Level.High);
            int med = findings.Count(f => f.Level == Level.Medium);
            int info = findings.Count(f => f.Level == Level.Info);
            int done = findings.Count(f => f.Done);

            sb.AppendLine(line);
            sb.AppendLine("  รายงานผลการตรวจ Hunt-Persistence by pasit.dev");
            sb.AppendLine(line);
            sb.AppendLine("เครื่อง        : " + Environment.MachineName);
            sb.AppendLine("ระบบปฏิบัติการ : " + Environment.OSVersion.VersionString);
            sb.AppendLine("ผู้ใช้           : " + Environment.UserDomainName + "\\" + Environment.UserName);
            sb.AppendLine("เวลาที่รายงาน  : " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            if (sc != null)
            {
                sb.AppendLine("เริ่มสแกน       : " + sc.StartedAt.ToString("yyyy-MM-dd HH:mm:ss") + "  (ใช้เวลา " + FormatSpan(sc.Elapsed) + ")");
                sb.AppendLine("ขอบเขต         : Autorun (Service / Task / Run key / Startup / WMI / Driver), สคริปต์ที่ถูกสั่งรัน, งานขุดเหรียญ, process ที่ใช้ทรัพยากรสูง");
                sb.AppendLine(string.Format("จำนวนที่ตรวจ   : {0:N0} รายการ", sc.ItemsChecked));
                if (sc.TotalCpu >= 0) sb.AppendLine(string.Format("CPU รวมขณะสแกน : {0:0.#}%", sc.TotalCpu));
            }
            sb.AppendLine();
            sb.AppendLine("สรุป");
            sb.AppendLine(thin);
            sb.AppendLine(string.Format("  อันตราย       : {0}", high));
            sb.AppendLine(string.Format("  ควรตรวจสอบ    : {0}", med));
            sb.AppendLine(string.Format("  ข้อมูล          : {0}", info));
            sb.AppendLine(string.Format("  จัดการแล้ว     : {0}", done));
            if (high == 0 && med == 0) sb.AppendLine("  >> ไม่พบรายการอันตรายหรือน่าสงสัย");
            sb.AppendLine();

            if (sc != null && sc.Notes.Count > 0)
            {
                sb.AppendLine("หมายเหตุ");
                sb.AppendLine(thin);
                foreach (string n in sc.Notes.Distinct()) sb.AppendLine("  - " + n);
                sb.AppendLine();
            }

            foreach (Level lv in new[] { Level.High, Level.Medium, Level.Info })
            {
                List<Finding> part = findings.Where(f => f.Level == lv).ToList();
                if (part.Count == 0) continue;
                string head = lv == Level.High ? "[อันตราย] ควรจัดการทันที" : lv == Level.Medium ? "[ควรตรวจสอบ] ตรวจสอบก่อนตัดสินใจ" : "[ข้อมูล] สำหรับประกอบการพิจารณา";
                sb.AppendLine(line);
                sb.AppendLine(head + "  (" + part.Count + " รายการ)");
                sb.AppendLine(line);
                int i = 0;
                foreach (Finding f in part)
                {
                    i++;
                    sb.AppendLine(string.Format("{0}. [{1}] {2}", i, f.Category, f.Name));
                    if (f.Reason.Length > 0) sb.AppendLine("   เหตุผล   : " + f.Reason);
                    if (f.Command.Length > 0) sb.AppendLine("   คำสั่ง    : " + f.Command);
                    if (f.Path.Length > 0) sb.AppendLine("   ไฟล์      : " + f.Path);
                    if (f.Signer.Length > 0 && f.Signer != "-") sb.AppendLine("   ลายเซ็น  : " + f.Signer);
                    foreach (string x in f.Files)
                    {
                        if (!string.Equals(x, f.Path, StringComparison.OrdinalIgnoreCase)) sb.AppendLine("   ไฟล์เกี่ยวข้อง: " + x);
                    }
                    sb.AppendLine("   สถานะ    : " + f.Status);
                    foreach (string l in f.Log) sb.AppendLine("      " + l);
                    sb.AppendLine();
                }
            }

            sb.AppendLine(line);
            sb.AppendLine("คำแนะนำหลังการตรวจ");
            sb.AppendLine(thin);
            sb.AppendLine("  1. เปิด Real-time protection ของ Windows Defender ไว้เสมอ และอัปเดต signature");
            sb.AppendLine("  2. เปลี่ยนรหัสผ่านบัญชีผู้ดูแลระบบ และปิดบัญชีที่ไม่ได้ใช้งาน");
            sb.AppendLine("  3. อัปเดต Windows และแอปเว็บ (IIS / ASP.NET) ให้เป็นเวอร์ชันล่าสุด");
            sb.AppendLine("  4. จำกัดการเข้าถึง RDP / FTP / เว็บจากอินเทอร์เน็ตเท่าที่จำเป็น");
            sb.AppendLine("  5. ไฟล์ที่กักกันอยู่ที่ " + Util.QuarantineRoot + " กู้คืนได้จากปุ่ม 'กู้คืนจากที่กักกัน'");
            sb.AppendLine("  6. ไฟล์สำรอง registry / task / WMI อยู่ที่ " + Path.Combine(Util.AppRoot, "Sessions"));
            sb.AppendLine();
            sb.AppendLine("Hunt-Persistence by pasit.dev");
            return sb.ToString();
        }

        public static string FormatSpan(TimeSpan t)
        {
            if (t.TotalHours >= 1) return string.Format("{0} ชม. {1} นาที {2} วินาที", (int)t.TotalHours, t.Minutes, t.Seconds);
            if (t.TotalMinutes >= 1) return string.Format("{0} นาที {1} วินาที", (int)t.TotalMinutes, t.Seconds);
            return string.Format("{0:0.#} วินาที", t.TotalSeconds);
        }

        public static string Save(string text, string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                string dir = Path.Combine(Util.AppRoot, "Reports");
                Directory.CreateDirectory(dir);
                path = Path.Combine(dir, "HuntReport_" + Environment.MachineName + "_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".txt");
            }
            File.WriteAllText(path, text, new UTF8Encoding(true));
            return path;
        }
    }
}
