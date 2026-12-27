using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace ShieldDesktop;

internal static class Program
{
    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();
        using var panel = new PanelWindow();
        Application.Run(panel);
    }
}

sealed class PanelWindow : Form
{
    readonly WebView2 browser = new() { Dock = DockStyle.Fill };
    readonly NotifyIcon tray = new() { Icon = SystemIcons.Shield, Text = "667 Shield" };
    readonly ContextMenuStrip menu = new();
    readonly FileTools tools = new();
    bool exiting;

    public PanelWindow()
    {
        Text = "667 Shield";
        Icon = tray.Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Shield;
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(820, 560);
        ClientSize = new Size(1080, 720);
        Controls.Add(browser);
        menu.Items.Add("Paneli aç", null, (_, _) => RestorePanel());
        menu.Items.Add("Panelden çık (arka plan çalışmaya devam eder)", null, (_, _) => ExitPanel());
        tray.ContextMenuStrip = menu;
        tray.DoubleClick += (_, _) => RestorePanel();
        tray.Visible = true;
        FormClosing += (_, e) =>
        {
            if (!exiting && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
            }
        };
        FormClosed += (_, _) => { tools.Dispose(); tray.Dispose(); menu.Dispose(); };
        Shown += async (_, _) =>
        {
            try { await OpenPanel(); _ = CheckUpdates(); }
            catch (Exception ex) when (!exiting)
            {
                MessageBox.Show(this, ex is WebView2RuntimeNotFoundException
                    ? "Panel için Microsoft Edge WebView2 Runtime kurulmalı."
                    : $"Panel açılamadı.\n{ex.Message}", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                ExitPanel();
            }
            catch (Exception) when (exiting) { }
        };
    }

    async Task CheckUpdates()
    {
        while (!exiting && !IsDisposed)
        {
            try
            {
                if (await Updates.Check() != null) { ExitPanel(); return; }
            }
            catch (Exception ex) { Debug.WriteLine(ex.Message); }
            await Task.Delay(TimeSpan.FromDays(1));
        }
    }

    void RestorePanel()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    void ExitPanel()
    {
        exiting = true;
        Close();
    }

    // Same port range as webui::ui_ports. Never execute HTML from a listener.
    static async Task<(Uri Url, string Token)?> FindPanel(HttpClient client)
    {
        async Task<(Uri Url, string Token)?> Probe(int port)
        {
            var url = new Uri($"http://127.0.0.1:{port}/");
            try
            {
                string page = await client.GetStringAsync(url);
                if (page.Contains("<title>667 Shield</title>"))
                {
                    var match = Regex.Match(page, "const TOKEN=\\\"([a-fA-F0-9]{64})\\\"");
                    if (match.Success) return (url, match.Groups[1].Value);
                }
            }
            catch (HttpRequestException) { }
            catch (TaskCanceledException) { }
            return null;
        }
        var results = await Task.WhenAll(Enumerable.Range(6670, 10).Select(Probe));
        return results.FirstOrDefault(answer => answer.HasValue);
    }

    async Task OpenPanel()
    {
        using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromMilliseconds(800),
            MaxResponseContentBufferSize = 512 * 1024
        };
        var panel = await FindPanel(client);
        if (exiting) return;
        if (panel == null)
        {
            var exe = Path.Combine(AppContext.BaseDirectory, "shield667.exe");
            if (!File.Exists(exe)) throw new FileNotFoundException("Aynı klasörde shield667.exe bulunamadı.");
            using var launcher = Process.Start(new ProcessStartInfo(exe, "start")
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = AppContext.BaseDirectory
            });
            for (int i = 0; i < 12 && panel == null && !exiting; i++)
            {
                await Task.Delay(250);
                panel = await FindPanel(client);
            }
        }
        if (exiting) return;
        var (url, token) = panel ?? throw new InvalidOperationException("Arka plan hizmetine ulaşılamadı.");
        using var template = new StreamReader(typeof(PanelWindow).Assembly.GetManifestResourceStream("panel.html")!);
        string nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        var page = Encoding.UTF8.GetBytes(template.ReadToEnd().Replace("__SHIELD_TOKEN__", token)
            .Replace("<script>", $"<script nonce=\"{nonce}\">"));
        var profile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                   "667 Shield", "WebView2");
        var env = await CoreWebView2Environment.CreateAsync(null, profile);
        if (exiting) return;
        await browser.EnsureCoreWebView2Async(env);
        if (exiting) return;
        var core = browser.CoreWebView2;
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.AreDefaultContextMenusEnabled = false;
        core.Settings.AreHostObjectsAllowed = false;
        core.Settings.IsWebMessageEnabled = true;
        bool approving = false;
        core.WebMessageReceived += async (_, e) =>
        {
            if (exiting || e.Source != url.AbsoluteUri || core.Source != url.AbsoluteUri) return;
            string message;
            try { message = e.TryGetWebMessageAsString(); }
            catch (ArgumentException) { return; }
            if (message != null && message.StartsWith("tools:",StringComparison.Ordinal))
            {
                var response = await tools.Request(message[6..]);
                if (!exiting && !IsDisposed && core.Source == url.AbsoluteUri)
                    core.PostWebMessageAsString("tools:" + response);
                return;
            }
            if (approving || message == null || !Regex.IsMatch(message, @"\Aapprove:[0-9a-f]{64}\z")) return;
            string digest = message["approve:".Length..];
            bool approved = false;
            approving = true;
            try
            {
                string exe = Path.Combine(AppContext.BaseDirectory, "shield667.exe");
                using var process = Process.Start(new ProcessStartInfo(exe, "approve " + digest)
                {
                    UseShellExecute = true, Verb = "runas", WorkingDirectory = AppContext.BaseDirectory
                });
                if (process != null)
                {
                    await process.WaitForExitAsync();
                    approved = process.ExitCode == 0;
                }
            }
            catch (System.ComponentModel.Win32Exception) { } // Includes cancelled UAC.
            catch (InvalidOperationException) { }
            finally { approving = false; }
            if (!exiting && !IsDisposed && core.Source == url.AbsoluteUri)
                core.PostWebMessageAsString((approved ? "approved:" : "denied:") + digest);
        };
        core.NavigationStarting += (_, e) => e.Cancel = e.Uri != url.AbsoluteUri;
        core.FrameNavigationStarting += (_, e) => e.Cancel = true;
        core.NewWindowRequested += (_, e) => e.Handled = true;
        core.DownloadStarting += (_, e) => e.Cancel = true;
        core.PermissionRequested += (_, e) => e.State = CoreWebView2PermissionState.Deny;
        core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
        core.WebResourceRequested += (_, e) =>
        {
            if (e.Request.Uri == url.AbsoluteUri && e.ResourceContext == CoreWebView2WebResourceContext.Document)
                e.Response = env.CreateWebResourceResponse(new MemoryStream(page), 200, "OK",
                    $"Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'");
            else if (!e.Request.Uri.StartsWith(url.AbsoluteUri + "api/", StringComparison.Ordinal))
                e.Response = env.CreateWebResourceResponse(null, 403, "Forbidden", "");
        };
        core.Navigate(url.AbsoluteUri);
    }
}
