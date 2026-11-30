using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;
using KillSwitch.Wfp.Policy;

namespace KillSwitch.Wfp.Tests;

public class PerAppPolicyTests
{
    [Fact]
    public void Per_app_mode_blocks_only_selected_apps()
    {
        var planner = new PolicyPlanner(new PolicyOptions { ProtectedApps = [@"C:\Apps\claude.exe"], EnableBootTimeFilters = false });
        var blocks = planner.BuildBaseline().Where(f => f.Action == FilterAction.Block).ToList();
        Assert.Equal(4, blocks.Count);
        Assert.All(blocks, b => Assert.Contains(b.Conditions, c => c is AppIdCondition a && a.ExecutablePath == @"C:\Apps\claude.exe"));
        Assert.All(blocks, b => Assert.True(b.ClearActionRight));
    }

    [Fact]
    public void Empty_list_keeps_system_wide_block()
    {
        var blocks = new PolicyPlanner(new PolicyOptions { EnableBootTimeFilters = false }).BuildBaseline()
            .Where(f => f.Action == FilterAction.Block).ToList();
        Assert.Equal(4, blocks.Count);
        Assert.All(blocks, b => Assert.Empty(b.Conditions));
    }

    [Fact]
    public void Provider_is_read_live()
    {
        IReadOnlyList<string> apps = [];
        var planner = new PolicyPlanner(new PolicyOptions { ProtectedAppsProvider = () => apps, EnableBootTimeFilters = false });
        Assert.DoesNotContain(planner.BuildBaseline(), f => f.Name.Contains("block-app"));
        apps = [@"C:\x.exe"];
        Assert.Contains(planner.BuildBaseline(), f => f.Name.Contains("block-app"));
    }
}
