using System.Net.NetworkInformation;

namespace KillSwitch.Network.Tests;

/// <summary>Requirement 8: PROTECTED requires proven traffic through the TUN adapter.</summary>
public class TunnelHealthTests
{
    private static TunnelObservation Healthy() => new(
        TunDetector.Detect([Fakes.Wifi(), Fakes.Tun()], ["singbox_tun"]),
        BestInterfaceIndexV4: 50,
        CoreProcessAlive: true,
        CoreHasEstablishedServerConnection: true,
        Probe: Fakes.Probe(3));

    [Fact]
    public void All_checks_pass_is_verified()
    {
        var a = TunnelHealthEvaluator.Evaluate(Healthy());
        Assert.True(a.IsVerified, string.Join("; ", a.Failures));
    }

    [Fact]
    public void Tun_up_and_core_alive_without_probe_is_not_verified()
    {
        var a = TunnelHealthEvaluator.Evaluate(Healthy() with { Probe = null });
        Assert.Equal(TunnelVerdict.Unverified, a.Verdict);
    }

    [Fact]
    public void Failed_probe_is_not_verified_even_if_everything_else_looks_fine()
    {
        var a = TunnelHealthEvaluator.Evaluate(Healthy() with { Probe = Fakes.Probe(1) });
        Assert.Equal(TunnelVerdict.Unverified, a.Verdict);
    }

    [Fact]
    public void Route_not_via_tun_is_not_verified()
    {
        var a = TunnelHealthEvaluator.Evaluate(Healthy() with { BestInterfaceIndexV4 = 12 });
        Assert.Equal(TunnelVerdict.Unverified, a.Verdict);
    }

    [Fact]
    public void No_established_tcp_server_connection_is_not_verified()
    {
        var a = TunnelHealthEvaluator.Evaluate(Healthy() with { CoreHasEstablishedServerConnection = false });
        Assert.Equal(TunnelVerdict.Unverified, a.Verdict);
    }

    [Fact]
    public void Udp_only_server_relies_on_probe()
    {
        Assert.True(TunnelHealthEvaluator.Evaluate(Healthy() with { CoreHasEstablishedServerConnection = null }).IsVerified);
        Assert.False(TunnelHealthEvaluator.Evaluate(Healthy() with { CoreHasEstablishedServerConnection = null, Probe = Fakes.Probe(0) }).IsVerified);
    }

    [Fact]
    public void Missing_or_down_tun_or_dead_core_is_down()
    {
        Assert.Equal(TunnelVerdict.Down, TunnelHealthEvaluator.Evaluate(Healthy() with
        {
            Tun = TunDetector.Detect([Fakes.Wifi()], ["singbox_tun"]),
        }).Verdict);
        Assert.Equal(TunnelVerdict.Down, TunnelHealthEvaluator.Evaluate(Healthy() with
        {
            Tun = TunDetector.Detect([Fakes.Tun(OperationalStatus.Down)], ["singbox_tun"]),
        }).Verdict);
        Assert.Equal(TunnelVerdict.Down, TunnelHealthEvaluator.Evaluate(Healthy() with { CoreProcessAlive = false }).Verdict);
    }

    [Fact]
    public void Ambiguous_tun_is_down()
    {
        var obs = Healthy() with { Tun = TunDetector.Detect([Fakes.Tun(), Fakes.Tun() with { Luid = 9 }], ["singbox_tun"]) };
        Assert.Equal(TunnelVerdict.Down, TunnelHealthEvaluator.Evaluate(obs).Verdict);
    }
}
