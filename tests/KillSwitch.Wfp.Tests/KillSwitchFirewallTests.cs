using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;
using KillSwitch.Wfp.Policy;
using Microsoft.Extensions.Logging.Abstractions;

namespace KillSwitch.Wfp.Tests;

public class KillSwitchFirewallTests
{
    private readonly FakeBfe _bfe = new();
    private readonly FakeFactory _factory;
    private readonly PolicyPlanner _planner = new();

    public KillSwitchFirewallTests() => _factory = new FakeFactory(_bfe);

    private KillSwitchFirewall NewFirewall() =>
        new(_factory, _planner, NullLogger<KillSwitchFirewall>.Instance);

    private int Count(FilterLifetime l) => _bfe.Filters.Values.Count(v => v.Filter.Lifetime == l);

    [Fact]
    public void Enable_installs_and_verifies_baseline()
    {
        using var fw = NewFirewall();
        var result = fw.EnableBaseline();

        Assert.True(result.BootTimeInstalled);
        Assert.True(_bfe.Provider && _bfe.SubLayer);
        Assert.Equal(result.PersistentFilters, Count(FilterLifetime.Persistent));
        Assert.True(fw.GetStatus().BaselineComplete);
    }

    [Fact]
    public void Enable_twice_is_idempotent()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        var first = _bfe.Filters.Count;
        fw.EnableBaseline();
        Assert.Equal(first, _bfe.Filters.Count);
    }

    [Fact]
    public void Wfp_failure_during_enable_rolls_back_completely()
    {
        _bfe.FailOnAdd = 5;
        using var fw = NewFirewall();

        Assert.Throws<WfpException>(() => fw.EnableBaseline());
        Assert.Empty(_bfe.Filters);
        Assert.False(_bfe.Provider);
    }

    [Fact]
    public void Reenable_repairs_missing_filters_without_removing_existing_ones()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        var victim = _bfe.Owned.First(f => f.Filter.Lifetime == FilterLifetime.Persistent && f.Filter.Action == FilterAction.Block);
        _bfe.Filters.Remove(victim.Filter.Id);
        var survivors = _bfe.Filters.Keys.ToHashSet();

        fw.EnableBaseline();

        Assert.True(survivors.IsSubsetOf(_bfe.Filters.Keys)); // nothing existing was removed/replaced
        Assert.Contains(_bfe.Owned, f => f.Filter.Key == victim.Filter.Key);
    }

    [Fact]
    public void Wfp_failure_during_repair_keeps_previous_blocks()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        foreach (var f in _bfe.Owned.Where(f => f.Filter.Name.StartsWith("baseline/ConnectV6")).ToList())
            _bfe.Filters.Remove(f.Filter.Id);
        var before = _bfe.Filters.Keys.ToHashSet();

        _bfe.FailOnAdd = _bfe.AddCalls + 2;
        Assert.Throws<WfpException>(() => fw.EnableBaseline());
        Assert.Equal(before, _bfe.Filters.Keys.ToHashSet());
    }

    [Fact]
    public void Enable_never_deletes_any_filter()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        _bfe.IgnoreDeletes = false;
        var ids = _bfe.Filters.Keys.ToHashSet();
        fw.EnableBaseline();
        Assert.Equal(ids, _bfe.Filters.Keys.ToHashSet());
    }

    [Fact]
    public void Permits_are_refused_without_baseline()
    {
        using var fw = NewFirewall();
        Assert.Throws<VerificationFailedException>(() => fw.ApplyDynamicPermits(TestData.Policy()));
        Assert.Empty(_bfe.Filters);
    }

    [Fact]
    public void Invalid_policy_is_rejected_before_touching_wfp()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        var before = _bfe.Filters.Count;
        Assert.Throws<PolicyValidationException>(() =>
            fw.ApplyDynamicPermits(TestData.Policy() with { PhysicalInterfaceLuids = [] }));
        Assert.Equal(before, _bfe.Filters.Count);
    }

    [Fact]
    public void Service_crash_removes_permits_but_keeps_persistent_blocks()
    {
        var fw = NewFirewall();
        fw.EnableBaseline();
        fw.ApplyDynamicPermits(TestData.Policy());
        Assert.True(Count(FilterLifetime.Dynamic) > 0);
        var persistent = Count(FilterLifetime.Persistent);

        // Crash: the process dies, BFE tears down the dynamic session. No DisableAll is called.
        _factory.Dynamic.Single().Dispose();

        Assert.Equal(0, Count(FilterLifetime.Dynamic));
        Assert.Equal(persistent, Count(FilterLifetime.Persistent));
    }

    [Fact]
    public void Service_stop_dispose_is_not_an_off()
    {
        var fw = NewFirewall();
        fw.EnableBaseline();
        fw.ApplyDynamicPermits(TestData.Policy());
        fw.Dispose();

        Assert.Equal(0, Count(FilterLifetime.Dynamic));
        Assert.True(Count(FilterLifetime.Persistent) > 0);
        Assert.True(Count(FilterLifetime.BootTime) > 0);
    }

    [Fact]
    public void Vpn_loss_clears_permits_and_keeps_blocks()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        fw.ApplyDynamicPermits(TestData.Policy());
        fw.ClearDynamicPermits();

        Assert.Equal(0, Count(FilterLifetime.Dynamic));
        Assert.True(fw.GetStatus().BaselineComplete);
    }

    [Fact]
    public void Tun_recreation_replaces_permits_atomically()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        fw.ApplyDynamicPermits(TestData.Policy());
        fw.ApplyDynamicPermits(TestData.Policy() with { TunInterfaceLuid = 0x0006_0000_0900_0000 });

        var names = _bfe.Filters.Values.Where(v => v.Filter.Lifetime == FilterLifetime.Dynamic).Select(v => v.Filter.Name).ToList();
        Assert.DoesNotContain(names, n => n.Contains($"permit-tun/{TestData.TunLuid}"));
        Assert.Contains(names, n => n.Contains("permit-tun/" + 0x0006_0000_0900_0000UL));
    }

    [Fact]
    public void Wfp_failure_while_updating_permits_drops_all_permits()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        fw.ApplyDynamicPermits(TestData.Policy());

        _bfe.FailOnAdd = _bfe.AddCalls + 2;
        Assert.Throws<WfpException>(() => fw.ApplyDynamicPermits(TestData.Policy() with { TunInterfaceLuid = 0x0006_0000_0900_0000 }));

        Assert.Equal(0, Count(FilterLifetime.Dynamic));
        Assert.True(fw.GetStatus().BaselineComplete);
    }

    [Fact]
    public void Identical_policy_is_not_reapplied()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        Assert.True(fw.ApplyDynamicPermits(TestData.Policy()));
        var calls = _bfe.AddCalls;
        Assert.False(fw.ApplyDynamicPermits(TestData.Policy()));
        Assert.Equal(calls, _bfe.AddCalls);
    }

    [Fact]
    public void Disable_removes_everything_and_is_verified()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        fw.ApplyDynamicPermits(TestData.Policy());

        var result = fw.DisableAll();

        Assert.True(result.Verified);
        Assert.Empty(_bfe.Filters);
        Assert.False(_bfe.Provider);
        Assert.False(_bfe.SubLayer);
    }

    [Fact]
    public void Disable_reports_unverified_when_filters_remain()
    {
        using var fw = NewFirewall();
        fw.EnableBaseline();
        _bfe.IgnoreDeletes = true;

        var result = fw.DisableAll();

        Assert.False(result.Verified);
        Assert.NotEmpty(result.RemainingFilters);
    }

    // T9
    [Fact]
    public void Disable_leaves_windows_firewall_and_third_party_filters_untouched()
    {
        var windowsFirewall = new Guid("4b153735-1049-4480-aab4-d1b9bdc03710"); // MPSSVC provider
        var otherSubLayer = Guid.NewGuid();
        _bfe.AddForeign("Windows Defender Firewall rule", windowsFirewall, otherSubLayer);
        _bfe.AddForeign("Antivirus filter (no provider)", null, otherSubLayer);
        _bfe.AddForeign("Other VPN dynamic filter", Guid.NewGuid(), Guid.NewGuid(), FilterLifetime.Dynamic);
        var foreignBefore = _bfe.Foreign.Select(f => f.Filter.Id).ToHashSet();

        using var fw = NewFirewall();
        fw.EnableBaseline();
        fw.ApplyDynamicPermits(TestData.Policy());
        var result = fw.DisableAll();

        Assert.True(result.Verified);
        Assert.Empty(_bfe.Owned);
        Assert.Equal(foreignBefore, _bfe.Foreign.Select(f => f.Filter.Id).ToHashSet());
        Assert.Equal(foreignBefore.Count, _bfe.Filters.Count);
    }

    [Fact]
    public void Disable_removes_filter_placed_in_our_sublayer_by_another_provider()
    {
        // Ownership is "our provider OR our sublayer": anything in our sublayer would affect our policy.
        _bfe.AddForeign("stray filter in our sublayer", Guid.NewGuid(), _bfe.Identity.SubLayerKey);
        using var fw = NewFirewall();
        fw.EnableBaseline();
        Assert.True(fw.DisableAll().Verified);
        Assert.Empty(_bfe.Filters);
    }

    [Fact]
    public void Service_crash_never_touches_foreign_filters()
    {
        _bfe.AddForeign("Windows Defender Firewall rule", Guid.NewGuid(), Guid.NewGuid());
        var fw = NewFirewall();
        fw.EnableBaseline();
        fw.ApplyDynamicPermits(TestData.Policy());
        _factory.Dynamic.Single().Dispose();
        Assert.Single(_bfe.Foreign);
    }
}
