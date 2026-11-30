using System.Net;
using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;
using KillSwitch.Wfp.Policy;

namespace KillSwitch.Wfp.Tests;

public class PolicyPlannerTests
{
    private readonly PolicyPlanner _planner = new();

    [Fact]
    public void Baseline_blocks_every_layer_persistently_with_hard_action()
    {
        var blocks = _planner.BuildBaseline()
            .Where(s => s.Action == FilterAction.Block && s.Lifetime == FilterLifetime.Persistent).ToList();

        Assert.Equal(Enum.GetValues<WfpLayer>().OrderBy(l => l), blocks.Select(b => b.Layer).OrderBy(l => l));
        Assert.All(blocks, b =>
        {
            Assert.Empty(b.Conditions);
            Assert.True(b.ClearActionRight);
            Assert.Equal(PolicyPlanner.WeightBlock, b.Weight);
        });
    }

    [Fact]
    public void Baseline_has_boot_time_copy_of_every_persistent_filter()
    {
        var all = _planner.BuildBaseline();
        var persistent = all.Count(s => s.Lifetime == FilterLifetime.Persistent);
        var boot = all.Count(s => s.Lifetime == FilterLifetime.BootTime);
        Assert.Equal(persistent, boot);
    }

    [Fact]
    public void Boot_time_can_be_disabled()
    {
        var planner = new PolicyPlanner(new PolicyOptions { EnableBootTimeFilters = false });
        Assert.DoesNotContain(planner.BuildBaseline(), s => s.Lifetime == FilterLifetime.BootTime);
    }

    [Fact]
    public void Baseline_never_contains_a_dynamic_filter_or_unconditioned_permit()
    {
        var all = _planner.BuildBaseline();
        Assert.DoesNotContain(all, s => s.Lifetime == FilterLifetime.Dynamic);
        Assert.All(all.Where(s => s.Action == FilterAction.Permit), s => Assert.NotEmpty(s.Conditions));
    }

    [Fact]
    public void Baseline_permits_stay_above_blocks_and_below_nothing_unsafe()
    {
        var all = _planner.BuildBaseline();
        Assert.All(all.Where(s => s.Action == FilterAction.Permit), s => Assert.True(s.Weight > PolicyPlanner.WeightBlock));
    }

    [Fact]
    public void Filter_keys_are_unique_and_deterministic()
    {
        var a = _planner.BuildBaseline().Concat(_planner.BuildDynamic(TestData.Policy())).ToList();
        var b = _planner.BuildBaseline().Concat(_planner.BuildDynamic(TestData.Policy())).ToList();
        Assert.Equal(a.Count, a.Select(s => s.Key).Distinct().Count());
        Assert.Equal(a.Select(s => s.Key), b.Select(s => s.Key));
    }

    [Fact]
    public void Dynamic_filters_are_all_dynamic_permits_with_conditions()
    {
        var specs = _planner.BuildDynamic(TestData.Policy());
        Assert.NotEmpty(specs);
        Assert.All(specs, s =>
        {
            Assert.Equal(FilterLifetime.Dynamic, s.Lifetime);
            Assert.Equal(FilterAction.Permit, s.Action);
            Assert.NotEmpty(s.Conditions);
        });
    }

    [Fact]
    public void Core_permit_requires_all_five_conditions()
    {
        var core = _planner.BuildDynamic(TestData.Policy()).Where(s => s.Name.Contains("permit-core")).ToList();
        Assert.Single(core);
        var c = core[0].Conditions;
        Assert.Contains(c, x => x is AppIdCondition a && a.ExecutablePath == TestData.Core.FullPath);
        Assert.Contains(c, x => x is RemoteAddressCondition r && r.Address.Equals(IPAddress.Parse("203.0.113.10")));
        Assert.Contains(c, x => x is RemotePortCondition { Port: 443 });
        Assert.Contains(c, x => x is ProtocolCondition { Protocol: IpProtocol.Tcp });
        Assert.Contains(c, x => x is LocalInterfaceCondition { Luid: TestData.WifiLuid });
        Assert.Equal(WfpLayer.ConnectV4, core[0].Layer);
    }

    [Fact]
    public void Core_permit_is_created_per_physical_interface_and_family()
    {
        var policy = TestData.Policy(
            new CoreEndpoint(IPAddress.Parse("203.0.113.10"), 443, IpProtocol.Tcp),
            new CoreEndpoint(IPAddress.Parse("2001:db8::10"), 8443, IpProtocol.Udp)) with
        {
            PhysicalInterfaceLuids = [TestData.WifiLuid, TestData.EthLuid],
        };
        var core = _planner.BuildDynamic(policy).Where(s => s.Name.Contains("permit-core")).ToList();
        Assert.Equal(4, core.Count);
        Assert.Equal(2, core.Count(s => s.Layer == WfpLayer.ConnectV6));
    }

    [Fact]
    public void Tun_permit_only_matches_tun_interface()
    {
        var tun = _planner.BuildDynamic(TestData.Policy()).Where(s => s.Name.Contains("permit-tun")).ToList();
        Assert.Equal(4, tun.Count);
        Assert.All(tun, s => Assert.Equal(new FilterCondition[] { new LocalInterfaceCondition(TestData.TunLuid) }, s.Conditions));
    }

    [Fact]
    public void No_tun_means_no_tun_permit()
    {
        var specs = _planner.BuildDynamic(TestData.Policy() with { TunInterfaceLuid = null });
        Assert.DoesNotContain(specs, s => s.Name.Contains("permit-tun"));
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("127.0.0.1")]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("224.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("169.254.1.1")]
    [InlineData("fe80::1")]
    [InlineData("ff02::1")]
    [InlineData("10.0.0.5")]
    [InlineData("172.16.3.4")]
    [InlineData("192.168.1.1")]
    [InlineData("fd00::1")]
    [InlineData("::ffff:127.0.0.1")]
    public void Rejects_unsafe_endpoint_addresses(string ip)
    {
        var policy = TestData.Policy(new CoreEndpoint(IPAddress.Parse(ip), 443, IpProtocol.Tcp));
        Assert.Throws<PolicyValidationException>(() => _planner.BuildDynamic(policy));
    }

    [Fact]
    public void Private_endpoint_allowed_only_with_option()
    {
        var policy = TestData.Policy(new CoreEndpoint(IPAddress.Parse("192.168.1.50"), 443, IpProtocol.Tcp));
        var planner = new PolicyPlanner(new PolicyOptions { AllowPrivateEndpoints = true });
        Assert.NotEmpty(planner.BuildDynamic(policy));
    }

    [Fact]
    public void Rejects_port_zero_and_non_tcp_udp()
    {
        Assert.Throws<PolicyValidationException>(() =>
            _planner.BuildDynamic(TestData.Policy(new CoreEndpoint(IPAddress.Parse("203.0.113.1"), 0, IpProtocol.Tcp))));
        Assert.Throws<PolicyValidationException>(() =>
            _planner.BuildDynamic(TestData.Policy(new CoreEndpoint(IPAddress.Parse("203.0.113.1"), 443, IpProtocol.Icmp))));
    }

    [Fact]
    public void Rejects_core_endpoints_without_interface_restriction_or_executable()
    {
        Assert.Throws<PolicyValidationException>(() =>
            _planner.BuildDynamic(TestData.Policy() with { PhysicalInterfaceLuids = [] }));
        Assert.Throws<PolicyValidationException>(() =>
            _planner.BuildDynamic(TestData.Policy() with { Cores = [new CoreGrant(null!, [])] }));
    }

    [Fact]
    public void Probe_only_tun_access_is_restricted_to_service_and_outbound()
    {
        var specs = _planner.BuildDynamic(TestData.Policy() with
        {
            TunAccess = TunAccess.ServiceProbeOnly,
            ServiceExecutable = TestData.Service,
        });
        Assert.DoesNotContain(specs, s => s.Name.Contains("permit-tun/"));
        var probe = specs.Where(s => s.Name.Contains("permit-tun-probe")).ToList();
        Assert.Equal(2, probe.Count);
        Assert.All(probe, s =>
        {
            Assert.Contains(s.Conditions, c => c is AppIdCondition a && a.ExecutablePath == TestData.Service.FullPath);
            Assert.Contains(s.Conditions, c => c is LocalInterfaceCondition { Luid: TestData.TunLuid });
            Assert.True(s.Layer is WfpLayer.ConnectV4 or WfpLayer.ConnectV6);
        });
    }

    [Fact]
    public void Probe_only_without_service_executable_is_rejected()
    {
        Assert.Throws<PolicyValidationException>(() =>
            _planner.BuildDynamic(TestData.Policy() with { TunAccess = TunAccess.ServiceProbeOnly }));
    }

    [Fact]
    public void Tun_access_none_creates_no_tun_permit_but_keeps_core_permit()
    {
        var specs = _planner.BuildDynamic(TestData.Policy() with { TunAccess = TunAccess.None });
        Assert.DoesNotContain(specs, s => s.Name.Contains("permit-tun"));
        Assert.Contains(specs, s => s.Name.Contains("permit-core"));
    }

    [Fact]
    public void Trusted_tunnel_app_is_limited_to_its_own_process_and_physical_adapters()
    {
        var wg = new VerifiedExecutable(@"C:\Program Files\WireGuard\wireguard.exe", new string('D', 64));
        var specs = _planner.BuildDynamic(TestData.Policy() with { TrustedTunnelApps = [wg], PhysicalInterfaceLuids = [TestData.WifiLuid, TestData.EthLuid] })
            .Where(s => s.Name.Contains("permit-tunnel-app")).ToList();
        Assert.Equal(4, specs.Count); // 2 adapters x IPv4/IPv6
        Assert.All(specs, s =>
        {
            Assert.Equal(2, s.Conditions.Count);
            Assert.Contains(s.Conditions, c => c is AppIdCondition a && a.ExecutablePath == wg.FullPath);
            Assert.Contains(s.Conditions, c => c is LocalInterfaceCondition);
            Assert.True(s.Layer is WfpLayer.ConnectV4 or WfpLayer.ConnectV6); // outbound only
        });
    }

    [Fact]
    public void Trusted_tunnel_app_without_uplinks_is_rejected()
    {
        var wg = new VerifiedExecutable(@"C:\Program Files\WireGuard\wireguard.exe", new string('D', 64));
        Assert.Throws<PolicyValidationException>(() => _planner.BuildDynamic(new DynamicPolicy { TrustedTunnelApps = [wg] }));
    }

    [Fact]
    public void Each_core_only_gets_its_own_endpoints()
    {
        var singBox = new VerifiedExecutable(@"C:\v2rayN\bin\sing_box\sing-box.exe", new string('C', 64));
        var policy = TestData.Policy() with
        {
            Cores =
            [
                new CoreGrant(TestData.Core, [new CoreEndpoint(IPAddress.Parse("203.0.113.1"), 443, IpProtocol.Tcp)]),
                new CoreGrant(singBox, [new CoreEndpoint(IPAddress.Parse("203.0.113.2"), 8443, IpProtocol.Udp)]),
            ],
        };
        var core = _planner.BuildDynamic(policy).Where(s => s.Name.Contains("permit-core")).ToList();
        Assert.Equal(2, core.Count);
        Assert.Contains(core, s => s.Conditions.Contains(new AppIdCondition(TestData.Core.FullPath)) &&
                                   s.Conditions.Contains(new RemoteAddressCondition(IPAddress.Parse("203.0.113.1"))));
        Assert.Contains(core, s => s.Conditions.Contains(new AppIdCondition(singBox.FullPath)) &&
                                   s.Conditions.Contains(new RemoteAddressCondition(IPAddress.Parse("203.0.113.2"))));
    }

    [Fact]
    public void Rejects_tun_equal_to_physical_and_zero_luids()
    {
        Assert.Throws<PolicyValidationException>(() =>
            _planner.BuildDynamic(TestData.Policy() with { PhysicalInterfaceLuids = [TestData.TunLuid] }));
        Assert.Throws<PolicyValidationException>(() =>
            _planner.BuildDynamic(TestData.Policy() with { TunInterfaceLuid = 0 }));
    }

    [Fact]
    public void Rejects_too_many_endpoints()
    {
        var eps = Enumerable.Range(1, 33)
            .Select(i => new CoreEndpoint(IPAddress.Parse($"203.0.113.{i}"), 443, IpProtocol.Tcp)).ToArray();
        Assert.Throws<PolicyValidationException>(() => _planner.BuildDynamic(TestData.Policy(eps)));
    }

    [Fact]
    public void Bootstrap_resolver_is_restricted_to_service_and_doh_or_dot()
    {
        var policy = TestData.Policy() with
        {
            ServiceExecutable = TestData.Service,
            Resolver = new BootstrapResolver(IPAddress.Parse("1.1.1.1")),
        };
        var r = _planner.BuildDynamic(policy).Single(s => s.Name.Contains("permit-bootstrap"));
        Assert.Contains(r.Conditions, c => c is AppIdCondition a && a.ExecutablePath == TestData.Service.FullPath);
        Assert.Contains(r.Conditions, c => c is RemotePortCondition { Port: 443 });
        Assert.Contains(r.Conditions, c => c is LocalInterfaceCondition);

        Assert.Throws<PolicyValidationException>(() => _planner.BuildDynamic(policy with
        {
            Resolver = new BootstrapResolver(IPAddress.Parse("1.1.1.1"), 53),
        }));
        Assert.Throws<PolicyValidationException>(() => _planner.BuildDynamic(policy with { ServiceExecutable = null }));
    }
}
