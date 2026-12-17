using System;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("Hunt-Persistence")]
[assembly: AssemblyProduct("Hunt-Persistence")]
[assembly: AssemblyDescription("Hunt-Persistence by pasit.dev")]
[assembly: AssemblyCompany("pasit.dev")]
[assembly: AssemblyCopyright("pasit.dev")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace HuntPersistence
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += delegate(object s, ThreadExceptionEventArgs e) { ShowError(e.Exception); };
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e) { ShowError(e.ExceptionObject as Exception); };

            try { Util.SelfPath = Path.GetFullPath(Assembly.GetExecutingAssembly().Location); } catch { }

            if (!IsAdmin())
            {
                MessageBox.Show("กรุณาเปิดโปรแกรมด้วยสิทธิ์ Administrator (คลิกขวา → Run as administrator)",
                    MainForm.AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            try { Directory.CreateDirectory(Util.AppRoot); } catch { }
            Application.Run(new MainForm());
        }

        static bool IsAdmin()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        static void ShowError(Exception ex)
        {
            try
            {
                string msg = ex == null ? "Unknown error" : ex.ToString();
                try
                {
                    Directory.CreateDirectory(Util.AppRoot);
                    File.AppendAllText(Path.Combine(Util.AppRoot, "error.log"), DateTime.Now.ToString("s") + "\r\n" + msg + "\r\n\r\n");
                }
                catch { }
                MessageBox.Show("เกิดข้อผิดพลาดที่ไม่คาดคิด:\r\n\r\n" + msg, MainForm.AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch { }
        }
    }
}
