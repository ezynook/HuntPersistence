using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace HuntPersistence
{
    /// <summary>
    /// ตรวจลายเซ็นดิจิทัล (รวม catalog signature ของไฟล์ระบบ) ด้วย Get-AuthenticodeSignature แบบเป็นชุด
    /// </summary>
    public class SignatureService
    {
        readonly Dictionary<string, SigInfo> cache = new Dictionary<string, SigInfo>(StringComparer.OrdinalIgnoreCase);
        public bool Failed;

        const string Script = @"param([string]$InFile,[string]$OutFile)
$ErrorActionPreference='SilentlyContinue'
$lines=[IO.File]::ReadAllLines($InFile,[Text.Encoding]::UTF8)
$res=New-Object 'System.Collections.Generic.List[string]'
foreach($p in $lines){
  if(-not $p){continue}
  $st='Missing';$sub=''
  if(Test-Path -LiteralPath $p -PathType Leaf){
    try{
      $s=Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
      $st=[string]$s.Status
      if($s.SignerCertificate){$sub=$s.SignerCertificate.Subject}
    }catch{$st='Error'}
  }
  $res.Add($p+[char]9+$st+[char]9+$sub)
}
[IO.File]::WriteAllLines($OutFile,$res,(New-Object Text.UTF8Encoding($false)))
";

        static SigInfo Missing()
        {
            SigInfo s = new SigInfo();
            s.Exists = false;
            s.Status = "Missing";
            return s;
        }

        static SigInfo UnknownSig()
        {
            SigInfo s = new SigInfo();
            s.Exists = true;
            s.Unknown = true;
            s.Status = "Error";
            return s;
        }

        public void Prefetch(IEnumerable<string> paths, Action<int, int> progress, Func<bool> cancel)
        {
            List<string> todo = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string p in paths)
            {
                if (string.IsNullOrEmpty(p) || cache.ContainsKey(p) || !seen.Add(p)) continue;
                bool exists;
                try { exists = File.Exists(p); } catch { exists = false; }
                if (!exists) { cache[p] = Missing(); continue; }
                todo.Add(p);
            }
            if (todo.Count == 0) return;

            string dir = Path.Combine(Path.GetTempPath(), "HuntPersistence");
            Directory.CreateDirectory(dir);
            string ps1 = Path.Combine(dir, "sig.ps1");
            File.WriteAllText(ps1, Script, new UTF8Encoding(true));
            string psExe = Path.Combine(Util.WinDir, @"System32\WindowsPowerShell\v1.0\powershell.exe");

            // แบ่งเป็นชุดแล้วรัน PowerShell หลายตัวพร้อมกันเพื่อความเร็ว
            int workers = Math.Max(1, Math.Min(4, Environment.ProcessorCount));
            int chunk = Math.Max(20, Math.Min(150, (todo.Count + workers - 1) / workers));
            Queue<List<string>> queue = new Queue<List<string>>();
            for (int i = 0; i < todo.Count; i += chunk) queue.Enqueue(todo.GetRange(i, Math.Min(chunk, todo.Count - i)));
            int done = 0;
            int total = todo.Count;
            object gate = new object();
            List<Thread> threads = new List<Thread>();
            for (int w = 0; w < Math.Min(workers, queue.Count); w++)
            {
                int id = w;
                Thread t = new Thread(delegate()
                {
                    while (true)
                    {
                        List<string> part;
                        lock (gate)
                        {
                            if (queue.Count == 0 || (cancel != null && cancel())) return;
                            part = queue.Dequeue();
                        }
                        RunChunk(part, dir, ps1, psExe, id);
                        int d;
                        lock (gate) { done += part.Count; d = done; }
                        if (progress != null) progress(d, total);
                    }
                });
                t.IsBackground = true;
                t.Start();
                threads.Add(t);
            }
            foreach (Thread t in threads) t.Join();
        }

        void RunChunk(List<string> part, string dir, string ps1, string psExe, int id)
        {
            string inF = Path.Combine(dir, "in" + id + ".txt");
            string outF = Path.Combine(dir, "out" + id + ".txt");
            File.WriteAllLines(inF, part.ToArray(), new UTF8Encoding(false));
            try { if (File.Exists(outF)) File.Delete(outF); } catch { }
            string o;
            Util.Run(psExe, string.Format("-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{0}\" -InFile \"{1}\" -OutFile \"{2}\"", ps1, inF, outF), 600000, out o);
            HashSet<string> got = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (File.Exists(outF))
            {
                foreach (string line in File.ReadAllLines(outF, Encoding.UTF8))
                {
                    string[] c = line.Split('\t');
                    if (c.Length < 2 || c[0].Length == 0) continue;
                    SigInfo s = new SigInfo();
                    s.Status = c[1];
                    s.Signer = c.Length > 2 ? c[2] : "";
                    s.Exists = s.Status != "Missing";
                    s.Valid = s.Status == "Valid";
                    s.Unknown = s.Status == "Error";
                    lock (cache) { cache[c[0]] = s; }
                    got.Add(c[0]);
                }
            }
            foreach (string p in part)
            {
                if (!got.Contains(p))
                {
                    lock (cache) { cache[p] = UnknownSig(); }
                    Failed = true;
                }
            }
        }

        public SigInfo Get(string path)
        {
            if (string.IsNullOrEmpty(path)) return Missing();
            SigInfo s;
            lock (cache) { if (cache.TryGetValue(path, out s)) return s; }
            Prefetch(new[] { path }, null, null);
            lock (cache) { if (cache.TryGetValue(path, out s)) return s; }
            return UnknownSig();
        }
    }
}
