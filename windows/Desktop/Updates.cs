using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace ShieldDesktop;

static class Updates
{
    const string Repo = "revo667/667-shield";
    const string Installer = "667-Shield-Setup.exe";

    // Only signed production builds may start an update. A release must have
    // an exact newer version, matching GitHub digest AND the same signing cert.
    public static async Task<string?> Check()
    {
        string signer;
        try
        {
            using var self = X509Certificate.CreateFromSignedFile(Application.ExecutablePath);
            signer = self.GetCertHashString(HashAlgorithmName.SHA256);
        }
        catch (CryptographicException) { return null; }

        using var client = new HttpClient { Timeout = TimeSpan.FromMinutes(3), MaxResponseContentBufferSize = 160*1024*1024 };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("667Shield/1.0");
        using var release = JsonDocument.Parse(await client.GetByteArrayAsync($"https://api.github.com/repos/{Repo}/releases/latest"));
        var latest = release.RootElement;
        var tag = latest.GetProperty("tag_name").GetString();
        if (tag == null || !Version.TryParse(tag.TrimStart('v'),out var version) ||
            version.Build < 0 || version.Revision >= 0 || tag != $"v{version}" ||
            version <= typeof(Updates).Assembly.GetName().Version!) return null;

        var asset = latest.GetProperty("assets").EnumerateArray().First(a=>a.GetProperty("name").GetString()==Installer);
        var digest = asset.GetProperty("digest").GetString();
        var bytes = await client.GetByteArrayAsync($"https://github.com/{Repo}/releases/download/{tag}/{Installer}");
        if (!string.Equals(digest,"sha256:"+Convert.ToHexString(SHA256.HashData(bytes)),StringComparison.OrdinalIgnoreCase)) return null;

        string path = Path.Combine(Directory.CreateTempSubdirectory("667-update-").FullName,Installer);
        await File.WriteAllBytesAsync(path,bytes);
        try
        {
            using var file = File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            using var cert = X509Certificate.CreateFromSignedFile(path);
            if (cert.GetCertHashString(HashAlgorithmName.SHA256)!=signer ||
                !SHA256.HashData(file).SequenceEqual(SHA256.HashData(bytes))) return null;

            // Require Windows' own Authenticode validation, not just extraction
            // of a certificate. No release data is evaluated as a command.
            const string script = "$s=Get-AuthenticodeSignature -LiteralPath $env:SHIELD_PACKAGE; if ($s.Status -ne 'Valid') {exit 1}; exit 0";
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe")) {
                UseShellExecute=false, CreateNoWindow=true,
                Arguments="-NoProfile -NonInteractive -EncodedCommand "+Convert.ToBase64String(Encoding.Unicode.GetBytes(script))
            };
            psi.Environment["SHIELD_PACKAGE"]=path;
            using var check=Process.Start(psi)!;
            await check.WaitForExitAsync();
            var info=FileVersionInfo.GetVersionInfo(path);
            if (check.ExitCode!=0 || info.ProductName!="667 Shield" || info.ProductVersion!=version.ToString()) return null;

            if (MessageBox.Show($"İmzalı {tag} sürümü hazır. Kurulum başlatılsın mı?", "667 Shield",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return null;
            using var installer=Process.Start(new ProcessStartInfo(path){UseShellExecute=true,Verb="runas"});
            if (installer!=null) return tag;
            return null;
        }
        finally
        {
            try { File.Delete(path); Directory.Delete(Path.GetDirectoryName(path)!); }
            catch(Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* An active installer still owns the file. */ }
        }
    }
}
