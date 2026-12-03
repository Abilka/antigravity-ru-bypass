// AgPatch GUI — один .exe: найти Antigravity, пропатчить / откатить language_server.exe.
// Сборка: build.sh (mcs -target:winexe) или build-gui.bat на Windows.
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace AgPatch
{
    static class GuiEntry
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }

    sealed class MainForm : Form
    {
        readonly TextBox pathBox;
        readonly Label statusLabel;
        readonly Label detailLabel;
        readonly TextBox logBox;
        readonly Button patchBtn;
        readonly Button restoreBtn;
        readonly Button refreshBtn;
        readonly Button browseBtn;
        readonly Button elevateBtn;
        readonly CheckBox killBox;
        volatile bool busy;

        public MainForm()
        {
            Text = "AgPatch — Antigravity (Windows)";
            MinimumSize = new Size(560, 480);
            Size = new Size(640, 560);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9F);

            Label pathCaption = new Label();
            pathCaption.Text = "language_server.exe:";
            pathCaption.AutoSize = true;
            pathCaption.Location = new Point(12, 14);

            pathBox = new TextBox();
            pathBox.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            pathBox.Location = new Point(12, 34);
            pathBox.Width = ClientSize.Width - 110;

            browseBtn = new Button();
            browseBtn.Text = "Обзор…";
            browseBtn.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            browseBtn.Location = new Point(ClientSize.Width - 90, 32);
            browseBtn.Width = 78;
            browseBtn.Click += delegate { Browse(); };

            statusLabel = new Label();
            statusLabel.AutoSize = false;
            statusLabel.Location = new Point(12, 68);
            statusLabel.Size = new Size(ClientSize.Width - 24, 22);
            statusLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            statusLabel.Font = new Font(Font, FontStyle.Bold);
            statusLabel.Text = "Состояние: —";

            detailLabel = new Label();
            detailLabel.AutoSize = false;
            detailLabel.Location = new Point(12, 90);
            detailLabel.Size = new Size(ClientSize.Width - 24, 40);
            detailLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            detailLabel.ForeColor = Color.DimGray;
            detailLabel.Text = "";

            killBox = new CheckBox();
            killBox.Text = "Закрыть Antigravity перед записью";
            killBox.AutoSize = true;
            killBox.Checked = true;
            killBox.Location = new Point(12, 136);

            patchBtn = new Button();
            patchBtn.Text = "Пропатчить";
            patchBtn.Location = new Point(12, 164);
            patchBtn.Size = new Size(120, 32);
            patchBtn.Click += delegate { RunAction(true); };

            restoreBtn = new Button();
            restoreBtn.Text = "Восстановить";
            restoreBtn.Location = new Point(140, 164);
            restoreBtn.Size = new Size(120, 32);
            restoreBtn.Click += delegate { RunAction(false); };

            refreshBtn = new Button();
            refreshBtn.Text = "Обновить";
            refreshBtn.Location = new Point(268, 164);
            refreshBtn.Size = new Size(100, 32);
            refreshBtn.Click += delegate { RefreshStatus(); };

            elevateBtn = new Button();
            elevateBtn.Text = "От администратора";
            elevateBtn.Location = new Point(376, 164);
            elevateBtn.Size = new Size(140, 32);
            elevateBtn.Click += delegate { RestartElevated(); };
            elevateBtn.Visible = !IsAdmin();

            Label logCaption = new Label();
            logCaption.Text = "Лог:";
            logCaption.AutoSize = true;
            logCaption.Location = new Point(12, 208);

            logBox = new TextBox();
            logBox.Multiline = true;
            logBox.ReadOnly = true;
            logBox.ScrollBars = ScrollBars.Vertical;
            logBox.Font = new Font("Consolas", 9F);
            logBox.Location = new Point(12, 228);
            logBox.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            logBox.Size = new Size(ClientSize.Width - 24, ClientSize.Height - 248);

            Controls.Add(pathCaption);
            Controls.Add(pathBox);
            Controls.Add(browseBtn);
            Controls.Add(statusLabel);
            Controls.Add(detailLabel);
            Controls.Add(killBox);
            Controls.Add(patchBtn);
            Controls.Add(restoreBtn);
            Controls.Add(refreshBtn);
            Controls.Add(elevateBtn);
            Controls.Add(logCaption);
            Controls.Add(logBox);

            Engine.LogSink = AppendLog;

            string found = Engine.FindDefault();
            if (found != null)
                pathBox.Text = found;
            Load += delegate { RefreshStatus(); };
        }

        static bool IsAdmin()
        {
            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        void Browse()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Filter = "language_server.exe|language_server.exe|Исполняемые файлы (*.exe)|*.exe|Все файлы|*.*";
                dlg.Title = "Укажите language_server.exe из Antigravity";
                if (!string.IsNullOrEmpty(pathBox.Text))
                {
                    try
                    {
                        dlg.InitialDirectory = Path.GetDirectoryName(pathBox.Text);
                        dlg.FileName = Path.GetFileName(pathBox.Text);
                    }
                    catch { }
                }
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    pathBox.Text = dlg.FileName;
                    RefreshStatus();
                }
            }
        }

        void AppendLog(string msg)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<string>(AppendLog), msg);
                return;
            }
            if (logBox.Text.Length > 0)
                logBox.AppendText(Environment.NewLine);
            logBox.AppendText(msg);
        }

        void SetBusy(bool on)
        {
            busy = on;
            patchBtn.Enabled = !on;
            restoreBtn.Enabled = !on;
            refreshBtn.Enabled = !on;
            browseBtn.Enabled = !on;
            pathBox.ReadOnly = on;
        }

        void RefreshStatus()
        {
            string path = (pathBox.Text ?? "").Trim().Trim('"');
            if (string.IsNullOrEmpty(path))
            {
                statusLabel.Text = "Состояние: файл не указан";
                statusLabel.ForeColor = Color.DarkOrange;
                detailLabel.Text = "Нажмите «Обзор…» или укажите путь к language_server.exe\n"
                    + @"(обычно %LocalAppData%\Programs\antigravity\resources\bin\).";
                patchBtn.Enabled = false;
                restoreBtn.Enabled = false;
                return;
            }

            InspectResult info = Engine.Inspect(path, false);
            detailLabel.Text = BuildDetail(info);
            switch (info.Status)
            {
                case FileStatus.Stock:
                    statusLabel.Text = "Состояние: оригинал (не пропатчено)";
                    statusLabel.ForeColor = Color.DarkBlue;
                    patchBtn.Enabled = !busy;
                    restoreBtn.Enabled = !busy && info.HasBackup;
                    break;
                case FileStatus.Patched:
                    statusLabel.Text = "Состояние: пропатчено";
                    statusLabel.ForeColor = Color.DarkGreen;
                    patchBtn.Enabled = false;
                    restoreBtn.Enabled = !busy && info.HasBackup;
                    break;
                case FileStatus.UnknownBuild:
                    statusLabel.Text = "Состояние: неизвестная сборка";
                    statusLabel.ForeColor = Color.DarkRed;
                    patchBtn.Enabled = false;
                    restoreBtn.Enabled = !busy && info.HasBackup;
                    break;
                case FileStatus.UnexpectedBytes:
                    statusLabel.Text = "Состояние: неожиданные байты";
                    statusLabel.ForeColor = Color.DarkRed;
                    patchBtn.Enabled = false;
                    restoreBtn.Enabled = !busy && info.HasBackup;
                    break;
                case FileStatus.Missing:
                    statusLabel.Text = "Состояние: файл не найден";
                    statusLabel.ForeColor = Color.DarkOrange;
                    patchBtn.Enabled = false;
                    restoreBtn.Enabled = false;
                    break;
                default:
                    statusLabel.Text = "Состояние: ошибка — " + info.Message;
                    statusLabel.ForeColor = Color.DarkRed;
                    patchBtn.Enabled = false;
                    restoreBtn.Enabled = false;
                    break;
            }
        }

        static string BuildDetail(InspectResult info)
        {
            if (info.Status == FileStatus.Missing || info.Status == FileStatus.Error)
                return info.Message ?? "";
            StringBuilder sb = new StringBuilder();
            sb.Append("Размер: ").Append(info.Size).Append("  ·  Go: ").Append(info.GoVersion);
            if (!string.IsNullOrEmpty(info.SiteInfo))
                sb.Append("  ·  ").Append(info.SiteInfo);
            sb.AppendLine();
            if (!string.IsNullOrEmpty(info.Sha256) && info.Sha256.Length >= 16)
                sb.Append("SHA256: ").Append(info.Sha256.Substring(0, 16)).Append("…");
            sb.Append(info.HasBackup ? "  ·  .bak есть" : "  ·  .bak нет");
            if (!info.ByName && info.Status != FileStatus.UnknownBuild && info.Offset > 0)
                sb.Append("  ·  найдено по сигнатуре");
            return sb.ToString();
        }

        void RunAction(bool patch)
        {
            if (busy) return;
            string path = (pathBox.Text ?? "").Trim().Trim('"');
            if (string.IsNullOrEmpty(path))
            {
                MessageBox.Show(this, "Укажите путь к language_server.exe.", Text,
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string ask = patch
                ? "Пропатчить language_server.exe?\n\nAntigravity должен быть закрыт. Оригинал сохранится как .bak."
                : "Вернуть оригинал из language_server.exe.bak?";
            if (MessageBox.Show(this, ask, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            SetBusy(true);
            logBox.Clear();
            bool kill = killBox.Checked;
            ThreadPool.QueueUserWorkItem(delegate
            {
                int code;
                try
                {
                    code = patch ? Engine.ApplyPatch(path, kill) : Engine.Restore(path, kill);
                }
                catch (UnauthorizedAccessException e)
                {
                    AppendLog("Нет права записи: " + e.Message);
                    AppendLog("Если Antigravity в Program Files — нажмите «От администратора».");
                    code = 1;
                }
                catch (Exception e)
                {
                    AppendLog("Ошибка: " + e.Message);
                    code = 1;
                }

                BeginInvoke(new Action(delegate
                {
                    SetBusy(false);
                    RefreshStatus();
                    if (code == 0)
                        MessageBox.Show(this, patch ? "Готово. Можно запускать Antigravity." : "Оригинал возвращён.",
                            Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    else if (logBox.Text.IndexOf("администратор", StringComparison.OrdinalIgnoreCase) >= 0)
                        MessageBox.Show(this,
                            "Нет права записи. Нажмите «От администратора» и повторите.",
                            Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }));
            });
        }

        void RestartElevated()
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Application.ExecutablePath;
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);
                Close();
            }
            catch (Exception e)
            {
                MessageBox.Show(this, "Не удалось запросить права администратора:\n" + e.Message,
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}
