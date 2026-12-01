using KillSwitch.Core.Intent;
using KillSwitch.Wfp.Model;

namespace KillSwitch.Engine.Tests;

public class ProtectionEngineTests
{
    private static readonly CancellationToken Ct = CancellationToken.None;

    // ------------------------------------------------------------ startup (SECURITY-POLICY table)

    [Fact]
    public async Task Startup_intent_off_no_filters_stays_disabled_and_touches_nothing()
    {
        var r = new Rig { Intent = { Intent = Intent(DesiredProtection.Off) } };
        await r.Engine.StartupAsync(Ct);
        Assert.Equal(ProtectionState.Disabled, r.State);
        Assert.Empty(r.Fw.Calls);
    }

    [Fact]
    public async Task Startup_intent_on_without_filters_installs_baseline_then_protects()
    {
        var r = new Rig { Intent = { Intent = Intent(DesiredProtection.On) } };
        await r.Engine.StartupAsync(Ct);
        Assert.Equal("EnableBaseline", r.Fw.Calls[0]);
        Assert.Equal(ProtectionState.Protected, r.State);
    }

    [Fact]
    public async Task Startup_intent_off_with_filters_keeps_them_and_reports_error()
    {
        var r = new Rig { Intent = { Intent = Intent(DesiredProtection.Off) } };
        r.Fw.Baseline = true;
        await r.Engine.StartupAsync(Ct);
        Assert.Equal(ProtectionState.Error, r.State);
        Assert.True(r.Fw.Baseline);
        Assert.DoesNotContain("DisableAll", r.Fw.Calls);
    }

    [Fact]
    public async Task Startup_unknown_intent_with_filters_stays_protected()
    {
        var r = new Rig();
        r.Fw.Baseline = true;
        await r.Engine.StartupAsync(Ct);
        Assert.Equal(ProtectionState.Protected, r.State);
        Assert.DoesNotContain("DisableAll", r.Fw.Calls);
    }

    [Theory]
    [InlineData(DesiredProtection.On, true)]
    [InlineData(DesiredProtection.On, false)]
    [InlineData(DesiredProtection.Off, true)]
    [InlineData(DesiredProtection.Off, false)]
    [InlineData(DesiredProtection.Unknown, true)]
    [InlineData(DesiredProtection.Unknown, false)]
    public async Task Startup_never_removes_filters(DesiredProtection intent, bool filters)
    {
        var r = new Rig { Intent = { Intent = Intent(intent) } };
        r.Fw.Baseline = filters;
        await r.Engine.StartupAsync(Ct);
        Assert.DoesNotContain("DisableAll", r.Fw.Calls);
        if (filters) Assert.True(r.Fw.Baseline);
    }

    // ------------------------------------------------------------ enable / verification (requirement 8)

    [Fact]
    public async Task Enable_saves_intent_installs_baseline_first_and_protects_after_probe()
    {
        var r = new Rig();
        var res = await r.Engine.EnableAsync("alice", Ct);
        Assert.True(res.Ok);
        Assert.Equal(["Save:On"], r.Intent.Log);
        Assert.Equal("EnableBaseline", r.Fw.Calls[0]);
        Assert.Equal(ProtectionState.Protected, r.State);
        Assert.Equal(TunAccess.All, r.Fw.Permits!.TunAccess);
        Assert.True(r.Engine.Status.Tunnel!.IsVerified);
    }

    [Fact]
    public async Task Probe_runs_with_service_only_tun_access()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        Assert.Equal(TunAccess.ServiceProbeOnly, r.Prober.ObservedAccess);
    }

    [Fact]
    public async Task Failed_probe_never_grants_tun_to_everyone()
    {
        var r = new Rig();
        r.Prober.Successes = 1;
        await r.Engine.EnableAsync("alice", Ct);
        Assert.Equal(ProtectionState.Reconnecting, r.State);
        Assert.Equal(TunAccess.ServiceProbeOnly, r.Fw.Permits!.TunAccess);
        Assert.DoesNotContain("Apply:All", r.Fw.Calls);
    }

    [Fact]
    public async Task Tun_present_and_core_alive_but_route_elsewhere_is_not_protected()
    {
        var r = new Rig();
        r.Obs.BestIf = 12;
        await r.Engine.EnableAsync("alice", Ct);
        Assert.Equal(ProtectionState.Reconnecting, r.State);
        Assert.NotEqual(TunAccess.All, r.Fw.Permits!.TunAccess);
    }

    [Fact]
    public async Task Core_permit_exists_before_tunnel_so_vpn_can_connect()
    {
        var r = new Rig();
        r.Obs.Tun = null;
        await r.Engine.EnableAsync("alice", Ct);
        Assert.Equal(ProtectionState.VpnDisconnected, r.State);
        Assert.Equal(TunAccess.None, r.Fw.Permits!.TunAccess);
        Assert.Null(r.Fw.Permits.TunInterfaceLuid);
        var grant = Assert.Single(r.Fw.Permits.Cores);
        Assert.Equal("203.0.113.10", Assert.Single(grant.Endpoints).Address.ToString());
        Assert.Equal([r.Obs.Wifi.Luid], r.Fw.Permits.PhysicalInterfaceLuids);
    }

    // ------------------------------------------------------------ failure scenarios

    [Fact]
    public async Task Tun_disappears_removes_tun_permit_and_keeps_blocks()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        r.Obs.Tun = null;
        await r.Engine.ReevaluateAsync("network:Interface", Ct);
        Assert.Equal(ProtectionState.VpnDisconnected, r.State);
        Assert.Equal(TunAccess.None, r.Fw.Permits!.TunAccess);
        Assert.True(r.Fw.Baseline);
    }

    [Fact]
    public async Task Core_crash_is_vpn_disconnected_without_tun_access()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        r.Obs.CoreRunning = false;
        await r.Engine.ReevaluateAsync("core exited", Ct);
        Assert.Equal(ProtectionState.VpnDisconnected, r.State);
        Assert.Equal(TunAccess.None, r.Fw.Permits!.TunAccess);
        Assert.Empty(r.Fw.Permits.Cores);
    }

    [Fact]
    public async Task Reconnect_requires_new_verification_before_restoring_access()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        r.Obs.Tun = null;
        await r.Engine.ReevaluateAsync("tun gone", Ct);
        r.Obs.Tun = FakeObserver.Adapter("singbox_tun", 0x11, 51, "172.18.0.1");
        r.Obs.BestIf = 51;
        r.Prober.Successes = 0;
        await r.Engine.ReevaluateAsync("tun back", Ct);
        Assert.Equal(ProtectionState.Reconnecting, r.State);
        Assert.Equal(TunAccess.ServiceProbeOnly, r.Fw.Permits!.TunAccess);

        r.Prober.Successes = 3;
        await r.Engine.ReevaluateAsync("timer", Ct);
        Assert.Equal(ProtectionState.Protected, r.State);
        Assert.Equal(0x11UL, r.Fw.Permits!.TunInterfaceLuid);
    }

    [Fact]
    public async Task Adapter_carrying_the_core_server_connection_is_never_treated_as_tun()
    {
        var r = new Rig();
        // A "TUN" whose address is the one the core uses to reach its server ⇒ it is really the physical link.
        r.Obs.Tun = FakeObserver.Adapter("singbox_tun", 0x10, 50, "192.168.1.20");
        await r.Engine.EnableAsync("alice", Ct);
        Assert.Equal(ProtectionState.VpnDisconnected, r.State);
        Assert.Equal(TunAccess.None, r.Fw.Permits!.TunAccess);
        Assert.Equal(0, r.Prober.Calls);
    }

    [Fact]
    public async Task Test_core_routed_through_the_tun_does_not_disqualify_it()
    {
        var r = new Rig();
        // The main core reaches its server over Wi-Fi; a v2rayN latency-test core goes through the TUN.
        r.Obs.ExtraCoreConnections.Add(new(43, new System.Net.IPEndPoint(System.Net.IPAddress.Parse("172.18.0.1"), 50001),
            new System.Net.IPEndPoint(System.Net.IPAddress.Parse("198.51.100.7"), 443), true));
        await r.Engine.EnableAsync("alice", Ct);
        Assert.Equal(ProtectionState.Protected, r.State);
        Assert.Equal(TunAccess.All, r.Fw.Permits!.TunAccess);
    }

    [Fact]
    public async Task Wifi_to_ethernet_moves_core_permit_to_new_uplink()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        r.Obs.Wifi = FakeObserver.Adapter("Ethernet", 0x30, 7, "10.0.0.5");
        await r.Engine.ReevaluateAsync("network:Interface", Ct);
        Assert.Equal([0x30UL], r.Fw.Permits!.PhysicalInterfaceLuids);
    }

    [Fact]
    public async Task Firewall_failure_goes_error_clears_permits_and_never_disables()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        r.Fw.FailNextApply = true;
        r.Obs.Wifi = FakeObserver.Adapter("Ethernet", 0x30, 7, "10.0.0.5"); // force a policy change
        var res = await r.Engine.ReevaluateAsync("network", Ct);
        Assert.False(res.Ok);
        Assert.Equal(ProtectionState.Error, r.State);
        Assert.Null(r.Fw.Permits);
        Assert.True(r.Fw.Baseline);
        Assert.DoesNotContain("DisableAll", r.Fw.Calls);
    }

    [Fact]
    public async Task Baseline_failure_on_enable_is_error_without_permits()
    {
        var r = new Rig();
        r.Fw.FailEnable = true;
        var res = await r.Engine.EnableAsync("alice", Ct);
        Assert.False(res.Ok);
        Assert.Equal(ProtectionState.Error, r.State);
        Assert.Null(r.Fw.Permits);
    }

    [Fact]
    public async Task Tampered_baseline_is_repaired_on_next_evaluation()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        r.Fw.Baseline = false; // someone deleted our filters
        await r.Engine.ReevaluateAsync("timer", Ct);
        Assert.True(r.Fw.Baseline);
        Assert.Equal(2, r.Fw.Calls.Count(c => c == "EnableBaseline"));
    }

    [Fact]
    public async Task Unresolvable_domain_gives_no_core_permit()
    {
        var r = new Rig();
        r.Obs.ServerHost = "unknown.example.org";
        await r.Engine.EnableAsync("alice", Ct);
        Assert.Empty(r.Fw.Permits!.Cores);
        Assert.Contains(r.Log.Since(0), e => e.Category == SecurityCategory.Dns && e.Message.Contains("unknown.example.org"));
    }

    [Fact]
    public async Task Bootstrap_dns_is_sent_from_the_physical_adapter_not_tun()
    {
        var r = new Rig();
        r.Obs.ServerHost = "vpn.example.com";
        await r.Engine.EnableAsync("alice", Ct);
        Assert.Equal("192.168.1.20", r.Resolver.LastBind?.ToString());
    }

    [Fact]
    public async Task Domain_endpoint_is_resolved_to_exact_ip()
    {
        var r = new Rig();
        r.Obs.ServerHost = "vpn.example.com";
        await r.Engine.EnableAsync("alice", Ct);
        Assert.Equal("203.0.113.10", r.Fw.Permits!.Cores.Single().Endpoints.Single().Address.ToString());
    }

    // ------------------------------------------------------------ OFF

    [Fact]
    public async Task Disable_saves_intent_before_removing_and_reports_disabled_only_when_verified()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        var res = await r.Engine.DisableAsync("alice", Ct);
        Assert.True(res.Ok);
        Assert.Equal(["Save:On", "Save:Off"], r.Intent.Log);
        Assert.Equal(ProtectionState.Disabled, r.State);
        Assert.False(r.Engine.Status.ProtectionActive);
    }

    [Fact]
    public async Task Disable_with_leftover_filters_is_error_not_disabled()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        r.Fw.DisableLeavesFilters = true;
        var res = await r.Engine.DisableAsync("alice", Ct);
        Assert.False(res.Ok);
        Assert.Equal(ProtectionState.Error, r.State);
    }

    [Fact]
    public async Task After_disable_network_events_change_nothing()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        await r.Engine.DisableAsync("alice", Ct);
        var calls = r.Fw.Calls.Count;
        await r.Engine.ReevaluateAsync("network", Ct);
        Assert.Equal(calls, r.Fw.Calls.Count);          // observation only: no firewall call at all
        Assert.Null(r.Fw.Permits);
        Assert.False(r.Fw.Baseline);
        Assert.Equal(ProtectionState.Disabled, r.State);
        Assert.Equal("singbox_tun", r.Engine.Status.Network?.TunAlias); // dashboard still sees the VPN
    }

    [Fact]
    public async Task Every_transition_is_logged()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        r.Obs.Tun = null;
        await r.Engine.ReevaluateAsync("x", Ct);
        await r.Engine.DisableAsync("alice", Ct);
        var states = r.Log.Since(0).Where(e => e.Category == SecurityCategory.State && e.Message.Contains('→')).Select(e => e.Message).ToList();
        Assert.Contains(states, m => m.Contains("→ Initializing"));
        Assert.Contains(states, m => m.Contains("→ Protected"));
        Assert.Contains(states, m => m.Contains("→ VpnDisconnected"));
        Assert.Contains(states, m => m.Contains("→ Disabled"));
    }

    [Fact]
    public async Task Concurrent_commands_are_serialized()
    {
        var r = new Rig();
        await r.Engine.EnableAsync("alice", Ct);
        var tasks = Enumerable.Range(0, 20).Select(i => r.Engine.ReevaluateAsync($"burst {i}", Ct)).ToList();
        tasks.Add(r.Engine.DisableAsync("alice", Ct));
        await Task.WhenAll(tasks);
        Assert.Equal(ProtectionState.Disabled, r.State);
        Assert.Null(r.Fw.Permits);
    }

    private static ProtectionIntent Intent(DesiredProtection d) => new(d, DateTimeOffset.UtcNow, "test", "test");
}
