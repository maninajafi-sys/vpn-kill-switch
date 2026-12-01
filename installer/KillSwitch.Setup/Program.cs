using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;

// One-click installer: extracts the embedded payload, runs install.ps1 (we are already elevated via the
// manifest), then opens the dashboard as the signed-in user (through explorer, so it is not elevated).
internal static class Program
{
    private const string Title = "VPN Kill Switch Setup";

    [STAThread]
    private static int Main()
    {
        ApplicationConfiguration.Initialize();
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "";
        if (MessageBox.Show($"Install VPN Kill Switch {version} on this computer?\n\n" +
                            "The kill switch is NOT turned on automatically; you turn it on from the dashboard.",
                Title, MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK) return 1;

        var work = Path.Combine(Path.GetTempPath(), "vks-setup-" + Guid.NewGuid().ToString("N"));
        var log = Path.Combine(Path.GetTempPath(), "VPN-Kill-Switch-setup.log");
        try
        {
            using (var res = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip")
                             ?? throw new InvalidOperationException("Installer payload is missing."))
            using (var zip = new ZipArchive(res))
                zip.ExtractToDirectory(work);

            var ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            var psi = new ProcessStartInfo(ps)
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
            };
            var installDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VPN Kill Switch");
            foreach (var a in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", Path.Combine(work, "install.ps1"),
                                      "-SourceDir", work, "-InstallDir", installDir })
                psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEndAsync();
            var errors = p.StandardError.ReadToEndAsync();
            p.WaitForExit();
            File.WriteAllText(log, output.Result + Environment.NewLine + errors.Result);

            var app = Path.Combine(installDir, "KillSwitch.App.exe");
            if (p.ExitCode != 0 || !File.Exists(app))
            {
                MessageBox.Show($"Installation failed.\n\n{Tail(errors.Result + output.Result)}\n\nLog: {log}", Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 2;
            }

            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{app}\"") { UseShellExecute = false });
            MessageBox.Show("VPN Kill Switch was installed.\n\nThe dashboard is opening; it also lives in the Start menu and the system tray.\n" +
                            "Emergency: Start menu > VPN Kill Switch > Emergency Recovery.", Title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Installation failed: {ex.Message}", Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 3;
        }
        finally
        {
            try { Directory.Delete(work, true); } catch { /* temp cleanup is best effort */ }
        }
    }

    private static string Tail(string s)
    {
        var lines = s.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return string.Join("\n", lines.TakeLast(8));
    }
}
