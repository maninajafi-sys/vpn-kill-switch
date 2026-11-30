namespace KillSwitch.Network.Tests;

public class TunDetectorTests
{
    [Fact]
    public void Configured_name_wins()
    {
        var tun = Fakes.Tun();
        var d = TunDetector.Detect([Fakes.Wifi(), tun, Fakes.Loopback()], ["SINGBOX_TUN"]);
        Assert.Equal(TunMatchKind.ByConfiguredName, d.Kind);
        Assert.Same(tun, d.Adapter);
    }

    [Fact]
    public void Configured_name_missing_does_not_fall_back_to_heuristics()
    {
        var d = TunDetector.Detect([Fakes.Wifi(), Fakes.Tun()], ["xray0"]);
        Assert.Equal(TunMatchKind.None, d.Kind);
        Assert.Null(d.Adapter);
    }

    [Fact]
    public void Duplicate_configured_name_is_ambiguous()
    {
        var d = TunDetector.Detect([Fakes.Tun(), Fakes.Tun() with { Luid = 0x99 }], ["singbox_tun"]);
        Assert.Equal(TunMatchKind.Ambiguous, d.Kind);
        Assert.Null(d.Adapter);
    }

    [Fact]
    public void Single_heuristic_match_without_config()
    {
        var d = TunDetector.Detect([Fakes.Wifi(), Fakes.Tun()], []);
        Assert.Equal(TunMatchKind.ByHeuristic, d.Kind);
        Assert.NotNull(d.Adapter);
    }

    [Fact]
    public void Multiple_heuristic_matches_are_ambiguous_not_guessed()
    {
        var wg = Fakes.Adapter("WireGuard", "Wintun Userspace Tunnel", luid: 0x40);
        var d = TunDetector.Detect([Fakes.Wifi(), Fakes.Tun(), wg], []);
        Assert.Equal(TunMatchKind.Ambiguous, d.Kind);
        Assert.Null(d.Adapter);
    }

    [Theory]
    [InlineData(6)]   // Ethernet
    [InlineData(71)]  // Wi-Fi
    [InlineData(243)] // WWAN
    public void Configured_name_on_a_physical_adapter_is_refused(int ifType)
    {
        var physical = Fakes.Adapter("singbox_tun", "Intel(R) Ethernet", luid: ((ulong)ifType << 48) | 1);
        var d = TunDetector.Detect([physical], ["singbox_tun"]);
        Assert.Equal(TunMatchKind.None, d.Kind);
        Assert.Null(d.Adapter);
        Assert.Contains("physical", d.Reason);
    }

    [Fact]
    public void Heuristics_never_pick_a_physical_adapter()
    {
        var wifiNamedTun = Fakes.Adapter("tun-wifi", "Wireless", luid: (71UL << 48) | 2);
        var d = TunDetector.Detect([wifiNamedTun], []);
        Assert.Null(d.Adapter);
    }

    [Fact]
    public void Wintun_virtual_iftype_is_accepted()
    {
        var wintun = Fakes.Adapter("singbox_tun", "Wintun", luid: (53UL << 48) | 3);
        Assert.Same(wintun, TunDetector.Detect([wintun], ["singbox_tun"]).Adapter);
    }

    [Fact]
    public void Without_config_the_routed_virtual_adapter_is_the_tunnel()
    {
        var wg = Fakes.Adapter("MyTunnel", "WireGuard Tunnel", luid: (53UL << 48) | 7, index: 33);
        var other = Fakes.Adapter("vEthernet", "Hyper-V Virtual Ethernet Adapter", luid: (53UL << 48) | 8, index: 34);
        var d = TunDetector.Detect([Fakes.Wifi(), wg, other], [], bestInterfaceIndexV4: 33);
        Assert.Equal(TunMatchKind.ByRoute, d.Kind);
        Assert.Same(wg, d.Adapter);
    }

    [Fact]
    public void Route_through_a_physical_adapter_is_never_a_tunnel()
    {
        var wifi = Fakes.Adapter("Wi-Fi", "Intel Wi-Fi", luid: (71UL << 48) | 9, index: 12);
        var d = TunDetector.Detect([wifi], [], bestInterfaceIndexV4: 12);
        Assert.NotEqual(TunMatchKind.ByRoute, d.Kind);
        Assert.Null(d.Adapter);
    }

    [Fact]
    public void Configured_name_takes_precedence_over_route()
    {
        var tun = Fakes.Tun();
        var other = Fakes.Adapter("WireGuard", "WireGuard Tunnel", luid: 0x77, index: 60);
        Assert.Same(tun, TunDetector.Detect([tun, other], ["singbox_tun"], bestInterfaceIndexV4: 60).Adapter);
    }

    [Fact]
    public void Uplinks_exclude_tun_loopback_and_down_adapters()
    {
        var tun = Fakes.Tun();
        var down = Fakes.Adapter("Ethernet", luid: 0x50, status: System.Net.NetworkInformation.OperationalStatus.Down);
        var up = TunDetector.UplinkAdapters([Fakes.Wifi(), tun, Fakes.Loopback(), down], tun);
        Assert.Equal(["Wi-Fi"], up.Select(a => a.Alias));
    }
}
