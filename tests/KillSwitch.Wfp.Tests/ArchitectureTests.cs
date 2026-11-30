using System.Text.RegularExpressions;

namespace KillSwitch.Wfp.Tests;

/// <summary>
/// T11: source-level guard. Removing persistent filters (and the provider/sublayer) must only
/// be possible from the verified purge path used by manual OFF and manual recovery.
/// </summary>
public class ArchitectureTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null
               && !File.Exists(Path.Combine(dir.FullName, "KillSwitch.slnx"))
               && !File.Exists(Path.Combine(dir.FullName, "KillSwitch.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    private static IEnumerable<(string File, int Line, string Text)> Calls(string pattern)
    {
        var src = Path.Combine(RepoRoot(), "src");
        var regex = new Regex(pattern);
        foreach (var file in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")) continue;
            var lines = File.ReadAllLines(file);
            for (var i = 0; i < lines.Length; i++)
                if (regex.IsMatch(lines[i]) && !lines[i].TrimStart().StartsWith("//") && !lines[i].Contains("public "))
                    yield return (Path.GetRelativePath(src, file), i + 1, lines[i].Trim());
        }
    }

    [Fact]
    public void Scanner_is_not_vacuous()
    {
        Assert.Contains(Calls(@"\.DeleteFilter\("), c => c.File.EndsWith("FirewallPurger.cs"));
        Assert.Contains(Calls(@"\.TryDeleteSubLayer\("), c => c.File.EndsWith("FirewallPurger.cs"));
        Assert.Contains(Calls(@"FirewallPurger\.Purge\("), c => c.File.StartsWith("KillSwitch.Recovery"));
    }

    [Fact]
    public void Only_purger_and_dynamic_session_delete_filters()
    {
        var offenders = Calls(@"\.DeleteFilter\(")
            .Where(c => !(c.File.EndsWith("FirewallPurger.cs")
                          // dynamic permits, deleted only through the dynamic session handle
                          || (c.File.EndsWith("KillSwitchFirewall.cs") && c.Text.StartsWith("_dynamic.DeleteFilter("))))
            .ToList();
        Assert.True(offenders.Count == 0, "Unexpected filter deletion: " + string.Join("; ", offenders));
    }

    [Fact]
    public void Only_purger_deletes_provider_and_sublayer()
    {
        var offenders = Calls(@"\.TryDelete(SubLayer|Provider)\(")
            .Where(c => !c.File.EndsWith("FirewallPurger.cs"))
            .ToList();
        Assert.True(offenders.Count == 0, "Unexpected provider/sublayer deletion: " + string.Join("; ", offenders));
    }

    [Fact]
    public void Native_delete_api_is_only_called_inside_engine()
    {
        var offenders = Calls(@"Fwpm(Filter|SubLayer|Provider)Delete")
            .Where(c => !c.File.EndsWith("WfpNativeEngine.cs") && !c.File.EndsWith("NativeMethods.cs"))
            .ToList();
        Assert.True(offenders.Count == 0, "Native delete outside engine: " + string.Join("; ", offenders));
    }

    [Fact]
    public void Purge_is_only_reachable_from_manual_off_and_recovery()
    {
        var calls = Calls(@"(FirewallPurger\.Purge|\.DisableAll)\(").ToList();
        var offenders = calls
            .Where(c => !c.File.EndsWith("KillSwitchFirewall.cs") && !c.File.StartsWith("KillSwitch.Recovery")
                        && !c.File.EndsWith("ProtectionEngine.cs"))
            .ToList();
        Assert.True(offenders.Count == 0, "Purge reachable from: " + string.Join("; ", offenders));

        // In the engine, exactly one call, and it must be inside DisableAsync (explicit user OFF).
        var engineCalls = calls.Where(c => c.File.EndsWith("ProtectionEngine.cs")).ToList();
        Assert.Single(engineCalls);
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "src", "KillSwitch.Engine", "ProtectionEngine.cs"));
        var start = text.IndexOf("public Task<CommandResult> DisableAsync", StringComparison.Ordinal);
        var end = text.IndexOf("public Task<CommandResult> ReevaluateAsync", StringComparison.Ordinal);
        Assert.True(start > 0 && end > start);
        Assert.Contains("_fw.DisableAll()", text[start..end]);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(text, @"\.DisableAll\("));
    }

    [Fact]
    public void Dispose_of_firewall_never_purges()
    {
        var file = Path.Combine(RepoRoot(), "src", "KillSwitch.Wfp", "KillSwitchFirewall.cs");
        var text = File.ReadAllText(file);
        var dispose = text[text.IndexOf("public void Dispose()", StringComparison.Ordinal)..];
        Assert.DoesNotContain("Purge", dispose);
        Assert.DoesNotContain("DisableAll", dispose);
    }
}
