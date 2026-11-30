using KillSwitch.Core.Intent;

namespace KillSwitch.Wfp.Tests;

// T12 + C1
public class StartupPolicyTests
{
    [Theory]
    [InlineData(DesiredProtection.On, true, StartupAction.KeepAndBuildPermits)]
    [InlineData(DesiredProtection.On, false, StartupAction.InstallBaseline)]
    [InlineData(DesiredProtection.Off, true, StartupAction.KeepOrphanedAndReportError)]
    [InlineData(DesiredProtection.Off, false, StartupAction.None)]
    [InlineData(DesiredProtection.Unknown, true, StartupAction.KeepAndBuildPermits)]
    [InlineData(DesiredProtection.Unknown, false, StartupAction.None)]
    public void Decision_table(DesiredProtection intent, bool filters, StartupAction expected) =>
        Assert.Equal(expected, StartupPolicy.Decide(intent, filters));

    [Fact]
    public void No_startup_action_can_remove_filters()
    {
        var names = Enum.GetNames<StartupAction>();
        Assert.DoesNotContain(names, n => n.Contains("Remove") || n.Contains("Purge") || n.Contains("Disable") || n.Contains("Delete"));
    }

    [Fact]
    public void Existing_filters_are_always_kept_whatever_the_intent()
    {
        foreach (var intent in Enum.GetValues<DesiredProtection>())
            Assert.NotEqual(StartupAction.None, StartupPolicy.Decide(intent, ownedFiltersPresent: true));
    }

    [Fact]
    public void Missing_intent_file_is_unknown_not_off()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ks-intent-" + Guid.NewGuid().ToString("N"));
        var store = new IntentStore(dir, applyAcl: false);
        Assert.Equal(DesiredProtection.Unknown, store.Load().DesiredProtection);
    }

    [Fact]
    public void Corrupt_intent_file_is_unknown_not_off()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ks-intent-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "intent.json"), "{ not json");
            Assert.Equal(DesiredProtection.Unknown, new IntentStore(dir, applyAcl: false).Load().DesiredProtection);

            File.WriteAllText(Path.Combine(dir, "intent.json"), """{"DesiredProtection":"Banana"}""");
            Assert.Equal(DesiredProtection.Unknown, new IntentStore(dir, applyAcl: false).Load().DesiredProtection);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Intent_round_trips()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ks-intent-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new IntentStore(dir, applyAcl: false);
            store.Save(new ProtectionIntent(DesiredProtection.Off, DateTimeOffset.UtcNow, "u", "manual"));
            Assert.Equal(DesiredProtection.Off, store.Load().DesiredProtection);
        }
        finally { Directory.Delete(dir, true); }
    }
}
