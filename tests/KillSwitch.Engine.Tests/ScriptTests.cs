namespace KillSwitch.Engine.Tests;

/// <summary>
/// Installer and recovery scripts run under Windows PowerShell 5.1, which reads BOM-less files as ANSI:
/// any non-ASCII character (e.g. an em dash) can turn into a quote and break the script.
/// </summary>
public class ScriptTests
{
    private static IEnumerable<string> Scripts()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "KillSwitch.slnx"))) dir = dir.Parent;
        return Directory.EnumerateFiles(Path.Combine(dir!.FullName, "scripts"), "*.ps1");
    }

    [Fact]
    public void Scripts_are_ascii_only()
    {
        var offenders = Scripts()
            .SelectMany(f => File.ReadAllLines(f).Select((l, i) => (f, i, l)))
            .Where(x => x.l.Any(c => c > 127))
            .Select(x => $"{Path.GetFileName(x.f)}:{x.i + 1}")
            .ToList();
        Assert.True(offenders.Count == 0, "Non-ASCII characters in: " + string.Join(", ", offenders));
    }

    [Fact]
    public void Scripts_exist() =>
        Assert.Equal(["build-installer.ps1", "emergency-unblock.ps1", "install.ps1", "make-icon.ps1", "publish.ps1", "uninstall.ps1", "verify-leaks.ps1"],
            Scripts().Select(Path.GetFileName).Order());

    [Fact]
    public void Uninstall_never_deletes_files_before_verified_purge()
    {
        var text = File.ReadAllText(Scripts().Single(f => f.EndsWith("uninstall.ps1")));
        var purge = text.IndexOf("purge --yes", StringComparison.Ordinal);
        var abort = text.IndexOf("exit 2", StringComparison.Ordinal);
        var delete = text.IndexOf("Remove-Item $InstallDir", StringComparison.Ordinal);
        Assert.True(purge > 0 && abort > purge && delete > abort);
    }

    [Fact]
    public void Install_never_removes_filters_or_touches_windows_firewall()
    {
        var path = Scripts().Single(f => Path.GetFileName(f) == "install.ps1");
        var text = File.ReadAllText(path);
        // "purge" may only appear inside the manually-launched Emergency Recovery shortcut, never be executed.
        var executed = File.ReadAllLines(path).Where(l => l.TrimStart().StartsWith('&') && l.Contains("Recovery", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(executed);
        Assert.DoesNotContain("advfirewall", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("NetFirewall", text, StringComparison.OrdinalIgnoreCase);
    }
}
