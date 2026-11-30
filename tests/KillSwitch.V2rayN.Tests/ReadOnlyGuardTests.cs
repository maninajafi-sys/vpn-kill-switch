using System.Text.RegularExpressions;

namespace KillSwitch.V2rayN.Tests;

/// <summary>Requirement: never modify the user's v2rayN files. Source-level guard against any write API.</summary>
public class ReadOnlyGuardTests
{
    private static readonly Regex WriteApis = new(
        @"File\.(Write|Append|Create|Delete|Move|Copy|Replace|SetAttributes)|FileAccess\.(Write|ReadWrite)|FileMode\.(Create|Truncate|Append|OpenOrCreate|CreateNew)|Directory\.(Create|Delete|Move)|StreamWriter");

    [Fact]
    public void V2rayN_component_contains_no_write_apis()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "KillSwitch.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);

        var src = Path.Combine(dir!.FullName, "src", "KillSwitch.V2rayN");
        var files = Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")).ToList();
        Assert.NotEmpty(files);

        var offenders = files.SelectMany(f => File.ReadAllLines(f).Select((l, i) => (f, i, l)))
            .Where(x => WriteApis.IsMatch(x.l))
            .Select(x => $"{Path.GetFileName(x.f)}:{x.i + 1}: {x.l.Trim()}")
            .ToList();
        Assert.True(offenders.Count == 0, string.Join(Environment.NewLine, offenders));
    }
}
