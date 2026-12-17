using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace HuntPersistence
{
    public class RestoreForm : Form
    {
        ListView lv;
        TextBox txtLog;

        public RestoreForm()
        {
            Text = "กู้คืนจากที่กักกัน — " + MainForm.AppTitle;
            Icon = MainForm.AppIcon();
            Font = MainForm.PickFont(9f);
            StartPosition = FormStartPosition.CenterParent;
            Size = new Size(1000, 560);
            MinimumSize = new Size(700, 400);

            lv = new ListView();
            lv.Dock = DockStyle.Fill;
            lv.View = View.Details;
            lv.CheckBoxes = true;
            lv.FullRowSelect = true;
            lv.GridLines = true;
            lv.Columns.Add("เวลา", 140);
            lv.Columns.Add("ตำแหน่งเดิม", 470);
            lv.Columns.Add("SHA256", 150);
            lv.Columns.Add("Firewall rule", 150);

            txtLog = new TextBox();
            txtLog.Dock = DockStyle.Bottom;
            txtLog.Height = 110;
            txtLog.Multiline = true;
            txtLog.ReadOnly = true;
            txtLog.ScrollBars = ScrollBars.Vertical;

            FlowLayoutPanel acts = new FlowLayoutPanel();
            acts.Dock = DockStyle.Bottom;
            acts.AutoSize = true;
            acts.Padding = new Padding(6, 4, 6, 4);
            acts.Controls.Add(Btn("กู้คืนที่เลือก", OnRestore));
            acts.Controls.Add(Btn("ลบถาวรที่เลือก", OnDelete));
            acts.Controls.Add(Btn("เปิดโฟลเดอร์สำรอง (registry / task / WMI)", delegate
            {
                try
                {
                    string d = Path.Combine(Util.AppRoot, "Sessions");
                    Directory.CreateDirectory(d);
                    Process.Start("explorer.exe", "\"" + d + "\"");
                }
                catch { }
            }));
            acts.Controls.Add(Btn("ปิด", delegate { Close(); }));

            Label note = new Label();
            note.Dock = DockStyle.Top;
            note.AutoSize = false;
            note.Height = 40;
            note.Padding = new Padding(8, 6, 8, 0);
            note.Text = "กู้คืนเฉพาะไฟล์ (ปลดล็อก path และลบ Firewall rule ให้อัตโนมัติ) — service / task / registry / WMI ที่ลบไปแล้ว กู้คืนได้จากไฟล์สำรองในโฟลเดอร์ Sessions " +
                        "(.reg → reg import, .xml → schtasks /create /xml, .mof → mofcomp)";

            Controls.Add(lv);
            Controls.Add(txtLog);
            Controls.Add(acts);
            Controls.Add(note);
            Load += delegate { Reload(); };
        }

        static Button Btn(string text, EventHandler click)
        {
            Button b = new Button();
            b.Text = text;
            b.AutoSize = true;
            b.Padding = new Padding(6, 3, 6, 3);
            b.Click += click;
            return b;
        }

        void Reload()
        {
            lv.Items.Clear();
            List<QuarantineEntry> list;
            try { list = Remediator.ReadManifest(); }
            catch (Exception ex) { txtLog.Text = "อ่าน manifest ไม่ได้: " + ex.Message; return; }
            foreach (QuarantineEntry q in Enumerable.Reverse(list))
            {
                ListViewItem it = new ListViewItem(q.Time);
                it.SubItems.Add(q.Original);
                it.SubItems.Add(q.Sha256.Length > 16 ? q.Sha256.Substring(0, 16) + "..." : q.Sha256);
                it.SubItems.Add(q.FirewallRule);
                if (!File.Exists(q.Stored)) it.ForeColor = Color.Gray;
                it.Tag = q;
                lv.Items.Add(it);
            }
            if (list.Count == 0) txtLog.Text = "ยังไม่มีไฟล์ในที่กักกัน";
        }

        List<QuarantineEntry> Checked()
        {
            List<QuarantineEntry> res = new List<QuarantineEntry>();
            foreach (ListViewItem it in lv.CheckedItems)
            {
                QuarantineEntry q = it.Tag as QuarantineEntry;
                if (q != null) res.Add(q);
            }
            return res;
        }

        void OnRestore(object sender, EventArgs e)
        {
            List<QuarantineEntry> sel = Checked();
            if (sel.Count == 0) return;
            if (MessageBox.Show(this, "กู้คืน " + sel.Count + " ไฟล์กลับไปที่เดิม?\r\n\r\nไฟล์เหล่านี้ถูกตรวจว่าน่าสงสัย โปรดแน่ใจว่าเป็นไฟล์ที่ใช้งานจริง\r\n(รายการ autorun เดิมจะไม่ถูกสร้างกลับอัตโนมัติ)",
                    MainForm.AppTitle, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            List<string> log = new List<string>();
            foreach (QuarantineEntry q in sel) Remediator.Restore(q, log);
            txtLog.Text = string.Join("\r\n", log.ToArray());
            Reload();
            txtLog.Text = string.Join("\r\n", log.ToArray());
        }

        void OnDelete(object sender, EventArgs e)
        {
            List<QuarantineEntry> sel = Checked();
            if (sel.Count == 0) return;
            if (MessageBox.Show(this, "ลบ " + sel.Count + " ไฟล์ในที่กักกันถาวร? กู้คืนไม่ได้อีก\r\n(path ที่ล็อกไว้และ Firewall rule ยังคงอยู่)",
                    MainForm.AppTitle, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            List<string> log = new List<string>();
            foreach (QuarantineEntry q in sel) Remediator.DeleteQuarantined(q, log);
            Reload();
            txtLog.Text = string.Join("\r\n", log.ToArray());
        }
    }
}
