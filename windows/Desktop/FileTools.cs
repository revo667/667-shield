using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace ShieldDesktop;

// A non-elevated worker owns Downloads. It accepts item ids only.
sealed class FileTools : IDisposable
{
    readonly SemaphoreSlim gate = new(1,1);
    Process? worker;
    bool closed;

    public async Task<string> Request(string raw)
    {
        if (raw.Length > 256 || raw.Contains('\n') || raw.Contains('\r')) return "{}";
        await gate.WaitAsync();
        try
        {
            if (closed) return "{}";
            if (worker == null || worker.HasExited)
            {
                worker?.Dispose();
                worker = Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "shield667.exe"), "desktop-tools") {
                    WorkingDirectory = AppContext.BaseDirectory, UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardInput = true, RedirectStandardOutput = true,
                    StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8
                });
            }
            if (worker == null || worker.HasExited) return "{}";
            await worker.StandardInput.WriteLineAsync(raw);
            return await worker.StandardOutput.ReadLineAsync() ?? "{}";
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return JsonSerializer.Serialize(new {ok=false,error="Dosya araçları başlatılamadı."});
        }
        finally { gate.Release(); }
    }

    public void Dispose()
    {
        closed = true;
        try { worker?.StandardInput.Close(); }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException) { }
        worker?.Dispose();
    }
}
