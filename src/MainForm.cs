using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace HuntPersistence
{
    public class MainForm : Form
    {
        public const string AppTitle = "Hunt-Persistence by pasit.dev";

        CheckBox chkBlock;
        Button btnScan, btnStop, btnSelectHigh, btnClear, btnQuarantine, btnDelete, btnAllow, btnReport, btnRestore, btnOpenQ;
        ComboBox cboFilter;
        TextBox txtSearch, txtDetails;
        Label lblCounts;
        ListView lv;
        ToolStripStatusLabel lblStatus;
        ToolStripProgressBar progress;

        Scanner scanner;
        List<Finding> findings = new List<Finding>();
        bool busy;
        bool scanning;
        bool suppressCheck;
        string lastAutoReport;

        static readonly Color HighBack = Color.FromArgb(253, 226, 225);
        static readonly Color MedBack = Color.FromArgb(255, 244, 204);
        static readonly Color DoneFore = Color.FromArgb(107, 114, 128);
        static readonly Color Accent = Color.FromArgb(31, 41, 55);

        public MainForm()
        {
            Text = AppTitle;
            Icon = AppIcon();
            Font = PickFont(9f);
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(1280, 800);
            MinimumSize = new Size(980, 600);
            BuildUi();
            UpdateButtons();
            SetStatus("พร้อม — เลือกไดรฟ์แล้วกด 'เริ่มสแกน'", 0);
        }

        static Icon cachedIcon;

        /// <summary>ไอคอนของแอปที่ฝังอยู่ใน exe (สำรองด้วยไอคอนโล่ของระบบ)</summary>
        public static Icon AppIcon()
        {
            if (cachedIcon != null) return cachedIcon;
            try { cachedIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            if (cachedIcon == null) cachedIcon = SystemIcons.Shield;
            return cachedIcon;
        }

        public static Font PickFont(float size)
        {
            foreach (string n in new[] { "Leelawadee UI", "Tahoma", "Segoe UI" })
            {
                try
                {
                    Font f = new Font(n, size);
                    if (string.Equals(f.Name, n, StringComparison.OrdinalIgnoreCase)) return f;
                    f.Dispose();
                }
                catch { }
            }
            return new Font(FontFamily.GenericSansSerif, size);
        }

        // ================================================================ UI
        Button MakeButton(string text, EventHandler click)
        {
            Button b = new Button();
            b.Text = text;
            b.AutoSize = true;
            b.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            b.Padding = new Padding(6, 3, 6, 3);
            b.Margin = new Padding(3, 4, 3, 4);
            b.Click += click;
            return b;
        }

        static Label MakeLabel(string text)
        {
            Label l = new Label();
            l.Text = text;
            l.AutoSize = true;
            l.Margin = new Padding(6, 10, 2, 0);
            return l;
        }

        void BuildUi()
        {
            // ---- header
            Panel header = new Panel();
            header.Dock = DockStyle.Top;
            header.Height = 58;
            header.BackColor = Accent;
            Label t1 = new Label();
            t1.Text = "Hunt-Persistence";
            t1.ForeColor = Color.White;
            t1.Font = new Font(Font.FontFamily, 17f, FontStyle.Bold);
            t1.AutoSize = true;
            PictureBox logo = new PictureBox();
            logo.Size = new Size(42, 42);
            logo.Location = new Point(12, 8);
            logo.SizeMode = PictureBoxSizeMode.Zoom;
            try { logo.Image = new Icon(AppIcon(), 48, 48).ToBitmap(); } catch { }
            header.Controls.Add(logo);
            t1.Location = new Point(60, 10);
            Label t2 = new Label();
            t2.Text = "by pasit.dev";
            t2.ForeColor = Color.FromArgb(156, 163, 175);
            t2.Font = new Font(Font.FontFamily, 10f);
            t2.AutoSize = true;
            header.Controls.Add(t1);
            header.Controls.Add(t2);
            header.Layout += delegate { t2.Location = new Point(t1.Right + 6, t1.Bottom - t2.Height - 4); };
            Label t3 = new Label();
            t3.Text = "สคริปต์ autorun แปลกปลอม • งานขุดเหรียญ • process กินทรัพยากร — กักกัน ลบ บล็อก ไม่ต้องรีบูต";
            t3.ForeColor = Color.FromArgb(209, 213, 219);
            t3.AutoSize = true;
            t3.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            header.Controls.Add(t3);
            header.Resize += delegate { t3.Location = new Point(header.Width - t3.Width - 14, 22); };

            // ---- options
            FlowLayoutPanel opts = new FlowLayoutPanel();
            opts.Dock = DockStyle.Top;
            opts.AutoSize = true;
            opts.Padding = new Padding(6, 4, 6, 2);
            opts.WrapContents = true;
            Label scope = MakeLabel("ตรวจ: Service • Scheduled Task • Run key • Startup • WMI • Driver  +  สคริปต์ที่ถูกสั่งรัน • miner / mining pool • CPU/RAM สูง");
            scope.Margin = new Padding(6, 10, 10, 0);
            btnScan = MakeButton("เริ่มสแกน", OnScan);
            btnScan.Font = new Font(Font, FontStyle.Bold);
            btnScan.Margin = new Padding(6, 4, 3, 4);
            btnStop = MakeButton("หยุด", OnStop);
            opts.Controls.Add(btnScan);
            opts.Controls.Add(btnStop);
            opts.Controls.Add(scope);

            // ---- filter
            FlowLayoutPanel filt = new FlowLayoutPanel();
            filt.Dock = DockStyle.Top;
            filt.AutoSize = true;
            filt.Padding = new Padding(6, 0, 6, 2);
            filt.Controls.Add(MakeLabel("แสดง:"));
            cboFilter = new ComboBox();
            cboFilter.DropDownStyle = ComboBoxStyle.DropDownList;
            cboFilter.Items.AddRange(new object[] { "ทั้งหมด", "อันตราย", "ควรตรวจสอบ", "ข้อมูล", "อันตราย + ควรตรวจสอบ" });
            cboFilter.SelectedIndex = 0;
            cboFilter.Width = 170;
            cboFilter.Margin = new Padding(2, 6, 2, 0);
            cboFilter.SelectedIndexChanged += delegate { RefreshList(); };
            filt.Controls.Add(cboFilter);
            filt.Controls.Add(MakeLabel("ค้นหา:"));
            txtSearch = new TextBox();
            txtSearch.Width = 260;
            txtSearch.Margin = new Padding(2, 6, 2, 0);
            txtSearch.TextChanged += delegate { RefreshList(); };
            filt.Controls.Add(txtSearch);
            lblCounts = MakeLabel("");
            lblCounts.Margin = new Padding(16, 10, 2, 0);
            filt.Controls.Add(lblCounts);

            // ---- list + details
            SplitContainer split = new SplitContainer();
            split.Dock = DockStyle.Fill;
            split.Orientation = Orientation.Horizontal;
            lv = new ListView();
            lv.Dock = DockStyle.Fill;
            lv.View = View.Details;
            lv.CheckBoxes = true;
            lv.FullRowSelect = true;
            lv.GridLines = true;
            lv.HideSelection = false;
            lv.Columns.Add("ระดับ", 95);
            lv.Columns.Add("หมวด", 150);
            lv.Columns.Add("ชื่อ", 250);
            lv.Columns.Add("เหตุผล", 330);
            lv.Columns.Add("Path / คำสั่ง", 300);
            lv.Columns.Add("ลายเซ็น", 140);
            lv.Columns.Add("สถานะ", 120);
            lv.ItemCheck += OnItemCheck;
            lv.ItemChecked += OnItemChecked;
            lv.SelectedIndexChanged += delegate { ShowDetails(); };
            lv.ContextMenuStrip = BuildContextMenu();
            split.Panel1.Controls.Add(lv);
            txtDetails = new TextBox();
            txtDetails.Dock = DockStyle.Fill;
            txtDetails.Multiline = true;
            txtDetails.ReadOnly = true;
            txtDetails.ScrollBars = ScrollBars.Both;
            txtDetails.WordWrap = false;
            txtDetails.BackColor = Color.FromArgb(249, 250, 251);
            split.Panel2.Controls.Add(txtDetails);

            // ---- actions
            FlowLayoutPanel acts = new FlowLayoutPanel();
            acts.Dock = DockStyle.Bottom;
            acts.AutoSize = true;
            acts.Padding = new Padding(6, 4, 6, 4);
            btnSelectHigh = MakeButton("เลือกอันตรายทั้งหมด", OnSelectHigh);
            btnClear = MakeButton("ล้างการเลือก", OnClearSel);
            chkBlock = new CheckBox();
            chkBlock.Text = "บล็อกไม่ให้กลับมา (ล็อก path + Firewall)";
            chkBlock.Checked = true;
            chkBlock.AutoSize = true;
            chkBlock.Margin = new Padding(12, 9, 8, 0);
            btnQuarantine = MakeButton("กักกันที่เลือก", OnQuarantine);
            btnQuarantine.Font = new Font(Font, FontStyle.Bold);
            btnDelete = MakeButton("ลบถาวรที่เลือก", OnDelete);
            btnDelete.ForeColor = Color.FromArgb(185, 28, 28);
            btnAllow = MakeButton("เพิ่มใน AllowList", OnAllow);
            btnReport = MakeButton("บันทึกรายงาน", OnReport);
            btnRestore = MakeButton("กู้คืนจากที่กักกัน", OnRestore);
            btnOpenQ = MakeButton("เปิดโฟลเดอร์กักกัน", OnOpenQ);
            acts.Controls.AddRange(new Control[] { btnSelectHigh, btnClear, chkBlock, btnQuarantine, btnDelete, btnAllow, btnReport, btnRestore, btnOpenQ });

            // ---- status
            StatusStrip ss = new StatusStrip();
            lblStatus = new ToolStripStatusLabel();
            lblStatus.Spring = true;
            lblStatus.TextAlign = ContentAlignment.MiddleLeft;
            progress = new ToolStripProgressBar();
            progress.Size = new Size(260, 16);
            ss.Items.Add(lblStatus);
            ss.Items.Add(progress);

            Controls.Add(split);
            Controls.Add(acts);
            Controls.Add(ss);
            Controls.Add(filt);
            Controls.Add(opts);
            Controls.Add(header);

            Shown += delegate
            {
                try { split.SplitterDistance = Math.Max(200, split.Height - 190); } catch { }
            };
        }

        ContextMenuStrip BuildContextMenu()
        {
            ContextMenuStrip m = new ContextMenuStrip();
            m.Items.Add("เปิดตำแหน่งไฟล์", null, delegate
            {
                Finding f = Current();
                if (f == null) return;
                string p = f.Files.Count > 0 ? f.Files[0] : f.Path;
                if (string.IsNullOrEmpty(p)) return;
                try
                {
                    if (File.Exists(p)) Process.Start("explorer.exe", "/select,\"" + p + "\"");
                    else if (Directory.Exists(Path.GetDirectoryName(p))) Process.Start("explorer.exe", "\"" + Path.GetDirectoryName(p) + "\"");
                }
                catch { }
            });
            m.Items.Add("คัดลอก Path / คำสั่ง", null, delegate
            {
                Finding f = Current();
                if (f == null) return;
                string s = f.Path.Length > 0 ? f.Path : f.Command;
                if (s.Length > 0) try { Clipboard.SetText(s); } catch { }
            });
            m.Items.Add("คัดลอกรายละเอียด", null, delegate
            {
                if (txtDetails.Text.Length > 0) try { Clipboard.SetText(txtDetails.Text); } catch { }
            });
            return m;
        }

        // ================================================================ list
        Finding Current()
        {
            if (lv.SelectedItems.Count == 0) return null;
            return lv.SelectedItems[0].Tag as Finding;
        }

        bool PassFilter(Finding f)
        {
            switch (cboFilter.SelectedIndex)
            {
                case 1: if (f.Level != Level.High) return false; break;
                case 2: if (f.Level != Level.Medium) return false; break;
                case 3: if (f.Level != Level.Info) return false; break;
                case 4: if (f.Level == Level.Info) return false; break;
            }
            string q = txtSearch.Text.Trim();
            if (q.Length == 0) return true;
            string all = f.Category + " " + f.Name + " " + f.Reason + " " + f.Command + " " + f.Path + " " + f.Signer + " " + f.Status;
            return all.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        static string PathText(Finding f)
        {
            if (f.Files.Count > 0) return f.Files[0];
            if (f.Command.Length > 0) return f.Command;
            return f.Path;
        }

        ListViewItem MakeItem(Finding f)
        {
            ListViewItem it = new ListViewItem(f.LevelText);
            it.SubItems.Add(f.Category);
            it.SubItems.Add(f.Name);
            it.SubItems.Add(f.Reason);
            it.SubItems.Add(PathText(f));
            it.SubItems.Add(f.Signer);
            it.SubItems.Add(f.Actionable || f.Done ? f.Status : "ข้อมูลเท่านั้น");
            it.Tag = f;
            PaintItem(it, f);
            it.Checked = f.Selected && f.Actionable;
            return it;
        }

        static void PaintItem(ListViewItem it, Finding f)
        {
            it.UseItemStyleForSubItems = true;
            if (f.Level == Level.High) it.BackColor = HighBack;
            else if (f.Level == Level.Medium) it.BackColor = MedBack;
            else it.BackColor = Color.White;
            if (f.Done) it.ForeColor = DoneFore;
        }

        void RefreshList()
        {
            suppressCheck = true;
            lv.BeginUpdate();
            try
            {
                lv.Items.Clear();
                foreach (Finding f in findings)
                {
                    if (PassFilter(f)) lv.Items.Add(MakeItem(f));
                }
            }
            finally
            {
                lv.EndUpdate();
                suppressCheck = false;
            }
            UpdateCounts();
            ShowDetails();
        }

        void UpdateItem(Finding f)
        {
            foreach (ListViewItem it in lv.Items)
            {
                if (it.Tag != f) continue;
                suppressCheck = true;
                it.SubItems[6].Text = f.Status;
                PaintItem(it, f);
                it.Checked = f.Selected && f.Actionable;
                suppressCheck = false;
            }
        }

        void UpdateCounts()
        {
            int h = findings.Count(x => x.Level == Level.High);
            int m = findings.Count(x => x.Level == Level.Medium);
            int i = findings.Count(x => x.Level == Level.Info);
            int s = findings.Count(x => x.Selected && x.Actionable);
            lblCounts.Text = string.Format("อันตราย {0}  |  ควรตรวจสอบ {1}  |  ข้อมูล {2}  |  เลือกไว้ {3}  |  แสดง {4}", h, m, i, s, lv.Items.Count);
        }

        void OnItemCheck(object sender, ItemCheckEventArgs e)
        {
            if (suppressCheck) return;
            Finding f = lv.Items[e.Index].Tag as Finding;
            if (f == null) return;
            if (busy || !f.Actionable) e.NewValue = CheckState.Unchecked;
        }

        void OnItemChecked(object sender, ItemCheckedEventArgs e)
        {
            if (suppressCheck) return;
            Finding f = e.Item.Tag as Finding;
            if (f == null) return;
            f.Selected = e.Item.Checked && f.Actionable;
            UpdateCounts();
            UpdateButtons();
        }

        void ShowDetails()
        {
            Finding f = Current();
            if (f == null) { txtDetails.Text = ""; return; }
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("ระดับ    : " + f.LevelText);
            sb.AppendLine("หมวด    : " + f.Category);
            sb.AppendLine("ชื่อ       : " + f.Name);
            sb.AppendLine("เหตุผล   : " + f.Reason);
            if (f.Command.Length > 0) sb.AppendLine("คำสั่ง    : " + f.Command);
            if (f.Path.Length > 0) sb.AppendLine("ไฟล์      : " + f.Path);
            foreach (string x in f.Files)
            {
                if (!string.Equals(x, f.Path, StringComparison.OrdinalIgnoreCase)) sb.AppendLine("ไฟล์เกี่ยวข้อง: " + x);
            }
            if (f.Signer.Length > 0) sb.AppendLine("ลายเซ็น  : " + f.Signer);
            sb.AppendLine("สถานะ    : " + (f.Actionable || f.Done ? f.Status : "ข้อมูลเท่านั้น (ตรวจและแก้ด้วยตนเอง)"));
            if (f.Log.Count > 0)
            {
                sb.AppendLine("ผลการดำเนินการ:");
                foreach (string l in f.Log) sb.AppendLine("   " + l);
            }
            txtDetails.Text = sb.ToString();
        }

        void SetStatus(string text, int pct)
        {
            lblStatus.Text = text;
            progress.Value = Math.Max(0, Math.Min(100, pct));
        }

        void UpdateButtons()
        {
            bool any = findings.Count > 0;
            bool sel = findings.Any(x => x.Selected && x.Actionable);
            btnScan.Enabled = !busy;
            btnStop.Enabled = scanning;
            btnSelectHigh.Enabled = !busy && any;
            btnClear.Enabled = !busy && any;
            btnQuarantine.Enabled = !busy && sel;
            btnDelete.Enabled = !busy && sel;
            btnAllow.Enabled = !busy && any;
            btnReport.Enabled = !busy && any;
            btnRestore.Enabled = !busy;
        }

        void Ui(Action a)
        {
            if (IsDisposed) return;
            try { BeginInvoke(a); } catch { }
        }

        static void RunSta(ThreadStart work)
        {
            Thread t = new Thread(work);
            t.IsBackground = true;
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
        }

        // ================================================================ allow list
        static string AllowListPath
        {
            get
            {
                string dir = string.IsNullOrEmpty(Util.SelfPath) ? Util.AppRoot : Path.GetDirectoryName(Util.SelfPath);
                return Path.Combine(dir, "allowlist.txt");
            }
        }

        static List<string> LoadAllow()
        {
            List<string> res = new List<string>();
            foreach (string p in new[] { AllowListPath, Path.Combine(Util.AppRoot, "allowlist.txt") })
            {
                try
                {
                    if (!File.Exists(p)) continue;
                    foreach (string l in File.ReadAllLines(p, Encoding.UTF8))
                    {
                        string s = l.Trim();
                        if (s.Length > 0 && !s.StartsWith("#") && !res.Contains(s)) res.Add(s);
                    }
                }
                catch { }
            }
            return res;
        }

        static string AllowPattern(Finding f)
        {
            if (f.Kind == Kind.Task && f.Get("TaskPath").Length > 0) return f.Get("TaskPath");
            if (f.Kind == Kind.Service || f.Kind == Kind.Driver)
            {
                if (f.Get("Name").Length > 0) return f.Get("Name");
            }
            if (f.Path.Length > 0 && !Util.IsInterpreter(f.Path)) return f.Path;
            if (f.Command.Length > 0) return f.Command;
            return f.Name;
        }

        // ================================================================ scan
        void OnScan(object sender, EventArgs e)
        {
            ScanOptions o = new ScanOptions();
            findings = new List<Finding>();
            RefreshList();
            txtDetails.Text = "";
            scanner = new Scanner(o, LoadAllow());
            scanner.Progress = delegate(string text, int pct) { Ui(delegate { SetStatus(text, pct); }); };
            scanning = true;
            busy = true;
            UpdateButtons();
            Scanner sc = scanner;
            RunSta(delegate
            {
                string err = null;
                try { sc.Run(); }
                catch (Exception ex) { err = ex.ToString(); }
                Ui(delegate { ScanDone(sc, err); });
            });
        }

        void ScanDone(Scanner sc, string err)
        {
            busy = false;
            scanning = false;
            findings = sc.Findings;
            RefreshList();
            UpdateButtons();
            int h = findings.Count(x => x.Level == Level.High);
            int m = findings.Count(x => x.Level == Level.Medium);
            string summary = string.Format("{0} — อันตราย {1}, ควรตรวจสอบ {2} | ตรวจ {3:N0} รายการ ใช้เวลา {4}",
                sc.Cancel ? "หยุดการสแกนแล้ว" : "สแกนเสร็จ", h, m, sc.ItemsChecked, ReportWriter.FormatSpan(sc.Elapsed));
            SetStatus(summary, 100);
            try { lastAutoReport = ReportWriter.Save(ReportWriter.Build(sc, findings), null); } catch { }
            if (err != null)
            {
                MessageBox.Show(this, "เกิดข้อผิดพลาดระหว่างสแกน:\r\n" + err, AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            string msg = summary;
            if (h == 0 && m == 0) msg += "\r\n\r\nไม่พบรายการอันตรายหรือน่าสงสัย";
            else msg += "\r\n\r\nตรวจรายละเอียดแต่ละรายการ ติ๊กเลือก แล้วกด 'กักกันที่เลือก'";
            if (!string.IsNullOrEmpty(lastAutoReport)) msg += "\r\n\r\nบันทึกรายงานอัตโนมัติไว้ที่:\r\n" + lastAutoReport;
            MessageBox.Show(this, msg, AppTitle, MessageBoxButtons.OK, h > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }

        void OnStop(object sender, EventArgs e)
        {
            if (scanner != null && scanning)
            {
                scanner.Cancel = true;
                SetStatus("กำลังหยุด ...", progress.Value);
            }
        }

        // ================================================================ selection
        void OnSelectHigh(object sender, EventArgs e)
        {
            foreach (Finding f in findings)
            {
                if (f.Level == Level.High && f.Actionable) f.Selected = true;
            }
            RefreshList();
            UpdateButtons();
        }

        void OnClearSel(object sender, EventArgs e)
        {
            foreach (Finding f in findings) f.Selected = false;
            RefreshList();
            UpdateButtons();
        }

        // ================================================================ actions
        void OnQuarantine(object sender, EventArgs e)
        {
            Remediate(false);
        }

        void OnDelete(object sender, EventArgs e)
        {
            Remediate(true);
        }

        void Remediate(bool permanent)
        {
            List<Finding> sel = findings.Where(x => x.Selected && x.Actionable).ToList();
            if (sel.Count == 0) return;
            int h = sel.Count(x => x.Level == Level.High);
            int m = sel.Count - h;
            bool block = chkBlock.Checked;
            StringBuilder sb = new StringBuilder();
            sb.AppendLine((permanent ? "ลบถาวร" : "กักกัน") + " " + sel.Count + " รายการ (อันตราย " + h + ", อื่น ๆ " + m + ")");
            sb.AppendLine();
            foreach (Finding f in sel.Take(12)) sb.AppendLine("• [" + f.Category + "] " + Util.Shorten(f.Name, 80));
            if (sel.Count > 12) sb.AppendLine("... และอีก " + (sel.Count - 12) + " รายการ");
            sb.AppendLine();
            sb.AppendLine("ขั้นตอน: สำรองค่าเดิม → หยุด/ปิดการทำงาน → ลบรายการ autorun → " + (permanent ? "ลบไฟล์ถาวร" : "ย้ายไฟล์เข้าที่กักกัน (กู้คืนได้)"));
            if (block) sb.AppendLine("และบล็อกไม่ให้กลับมา (ล็อก path + Firewall rule)");
            sb.AppendLine("ไม่มีการรีบูตเครื่อง");
            if (m > 0)
            {
                sb.AppendLine();
                sb.AppendLine("⚠ มีรายการระดับ 'ควรตรวจสอบ' " + m + " รายการ ซึ่งอาจเป็นโปรแกรมที่ใช้งานจริง โปรดแน่ใจก่อน");
            }
            sb.AppendLine();
            sb.AppendLine("ดำเนินการต่อหรือไม่?");
            if (MessageBox.Show(this, sb.ToString(), AppTitle, MessageBoxButtons.YesNo, permanent ? MessageBoxIcon.Warning : MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            if (permanent && MessageBox.Show(this, "ยืนยันอีกครั้ง: ไฟล์ที่ลบถาวรจะกู้คืนไม่ได้\r\n(ค่า registry / task ยังถูกสำรองไว้)\r\n\r\nลบถาวรเลยหรือไม่?",
                    AppTitle, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;

            busy = true;
            UpdateButtons();
            Remediator r = new Remediator();
            try { r.Begin(); }
            catch (Exception ex)
            {
                busy = false;
                UpdateButtons();
                MessageBox.Show(this, "สร้างโฟลเดอร์กักกันไม่ได้: " + ex.Message, AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            Scanner sc = scanner;
            RunSta(delegate
            {
                int i = 0;
                foreach (Finding f in sel)
                {
                    i++;
                    int pct = i * 100 / sel.Count;
                    string name = Util.Shorten(f.Name, 70);
                    Ui(delegate { SetStatus("กำลังจัดการ " + name, pct); });
                    r.Execute(f, permanent, block);
                    if (f.Done) f.Selected = false;
                    Finding ff = f;
                    Ui(delegate { UpdateItem(ff); });
                }
                Ui(delegate { RemediateDone(r, sel, sc); });
            });
        }

        void RemediateDone(Remediator r, List<Finding> sel, Scanner sc)
        {
            busy = false;
            int ok = sel.Count(x => x.Done);
            int partial = sel.Count(x => x.Status == "ทำได้บางส่วน");
            int fail = sel.Count - ok - partial;
            RefreshList();
            UpdateButtons();
            string rep = null;
            try { rep = ReportWriter.Save(ReportWriter.Build(sc, findings), null); lastAutoReport = rep; } catch { }
            SetStatus(string.Format("จัดการเสร็จ — สำเร็จ {0}, บางส่วน {1}, ไม่สำเร็จ {2}", ok, partial, fail), 100);
            string msg = string.Format("สำเร็จ {0} รายการ\r\nทำได้บางส่วน {1} รายการ\r\nไม่สำเร็จ {2} รายการ\r\n\r\nไฟล์สำรอง/บันทึก: {3}\r\nที่กักกัน: {4}",
                ok, partial, fail, r.SessionDir, r.QuarantineDir);
            if (rep != null) msg += "\r\nรายงาน: " + rep;
            if (partial + fail > 0) msg += "\r\n\r\nเลือกรายการเพื่อดูรายละเอียดสาเหตุในช่องด้านล่าง";
            MessageBox.Show(this, msg, AppTitle, MessageBoxButtons.OK, fail > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }

        void OnAllow(object sender, EventArgs e)
        {
            List<Finding> targets = new List<Finding>();
            foreach (ListViewItem it in lv.SelectedItems)
            {
                Finding f = it.Tag as Finding;
                if (f != null) targets.Add(f);
            }
            if (targets.Count == 0)
            {
                MessageBox.Show(this, "คลิกเลือกแถว (ไฮไลต์) ที่ต้องการให้ข้ามในการสแกนครั้งถัดไปก่อน", AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            List<string> pats = targets.Select(AllowPattern).Where(x => !string.IsNullOrEmpty(x)).Distinct().ToList();
            string msg = "เพิ่มรายการต่อไปนี้ใน AllowList (จะไม่แสดงในการสแกนครั้งถัดไป):\r\n\r\n" + string.Join("\r\n", pats.Select(x => "• " + x).ToArray()) +
                         "\r\n\r\nไฟล์: " + AllowListPath;
            if (MessageBox.Show(this, msg, AppTitle, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            string path = AllowListPath;
            try
            {
                if (!File.Exists(path))
                    File.WriteAllText(path, "# Hunt-Persistence AllowList — 1 บรรทัดต่อ 1 รายการ (ชื่อ service/task, path, หรือคำสั่ง) ใช้ * เป็น wildcard ได้\r\n", new UTF8Encoding(true));
                File.AppendAllText(path, string.Join("\r\n", pats.ToArray()) + "\r\n", new UTF8Encoding(false));
            }
            catch
            {
                try
                {
                    Directory.CreateDirectory(Util.AppRoot);
                    path = Path.Combine(Util.AppRoot, "allowlist.txt");
                    File.AppendAllText(path, string.Join("\r\n", pats.ToArray()) + "\r\n", new UTF8Encoding(true));
                }
                catch (Exception ex2)
                {
                    MessageBox.Show(this, "บันทึก AllowList ไม่ได้: " + ex2.Message, AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
            }
            foreach (Finding f in targets) findings.Remove(f);
            RefreshList();
            UpdateButtons();
            SetStatus("เพิ่ม " + pats.Count + " รายการใน AllowList แล้ว (" + path + ")", progress.Value);
        }

        void OnReport(object sender, EventArgs e)
        {
            using (SaveFileDialog d = new SaveFileDialog())
            {
                d.Title = "บันทึกรายงาน";
                d.Filter = "Text file (*.txt)|*.txt";
                d.FileName = "HuntReport_" + Environment.MachineName + "_" + DateTime.Now.ToString("yyyyMMdd_HHmm") + ".txt";
                d.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
                if (d.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    ReportWriter.Save(ReportWriter.Build(scanner, findings), d.FileName);
                    if (MessageBox.Show(this, "บันทึกรายงานแล้ว:\r\n" + d.FileName + "\r\n\r\nเปิดดูเลยหรือไม่?", AppTitle, MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
                        Process.Start("notepad.exe", "\"" + d.FileName + "\"");
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "บันทึกไม่ได้: " + ex.Message, AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        void OnRestore(object sender, EventArgs e)
        {
            using (RestoreForm f = new RestoreForm())
            {
                f.ShowDialog(this);
            }
        }

        void OnOpenQ(object sender, EventArgs e)
        {
            try
            {
                Directory.CreateDirectory(Util.QuarantineRoot);
                Process.Start("explorer.exe", "\"" + Util.AppRoot + "\"");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (busy)
            {
                if (MessageBox.Show(this, "กำลังทำงานอยู่ ต้องการปิดโปรแกรมหรือไม่?", AppTitle, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                {
                    e.Cancel = true;
                    return;
                }
                if (scanner != null) scanner.Cancel = true;
            }
            base.OnFormClosing(e);
        }
    }
}
