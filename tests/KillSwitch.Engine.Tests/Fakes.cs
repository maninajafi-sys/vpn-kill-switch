using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.CompilerServices;
using KillSwitch.Core.Intent;
using KillSwitch.Core.Model;
using KillSwitch.Engine.Dns;
using KillSwitch.Network;
using KillSwitch.Wfp;
using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;
using Microsoft.Extensions.Logging.Abstractions;

namespace KillSwitch.Engine.Tests;

internal sealed class FakeFirewall : IKillSwitchFirewall
{
    public bool Baseline;
    public DynamicPolicy? Permits;
    public readonly List<string> Calls = new();
    public bool FailNextApply;
    public bool FailEnable;
    public bool DisableLeavesFilters;

    public BaselineResult EnableBaseline()
    {
        Calls.Add("EnableBaseline");
        if (FailEnable) throw new WfpException("FwpmFilterAdd0", 0x80320009);
        Baseline = true;
        return new BaselineResult(26, true);
    }

    public bool ApplyDynamicPermits(DynamicPolicy policy)
    {
        if (!Baseline) throw new VerificationFailedException("no baseline");
        if (FailNextApply)
        {
            FailNextApply = false;
            Permits = null; // real firewall drops the dynamic session on failure
            throw new WfpException("FwpmFilterAdd0", 0x80320001);
        }
        Calls.Add($"Apply:{policy.TunAccess}");
        Permits = policy;
        return true;
    }

    public void ClearDynamicPermits()
    {
        Calls.Add("Clear");
        Permits = null;
    }

    public PurgeResult DisableAll()
    {
        Calls.Add("DisableAll");
        Permits = null;
        if (DisableLeavesFilters)
            return new PurgeResult(10, [new OwnedFilter(1, Guid.NewGuid(), "stuck", FilterLifetime.Persistent, FilterAction.Block)], false, false);
        Baseline = false;
        return new PurgeResult(26, [], true, true);
    }

    public FirewallStatus GetStatus()
    {
        var filters = new List<OwnedFilter>();
        if (Baseline) filters.Add(new OwnedFilter(1, Guid.NewGuid(), "baseline", FilterLifetime.Persistent, FilterAction.Block));
        return new FirewallStatus(Baseline, Baseline, Baseline, filters);
    }

    public void Dispose() => Permits = null;
}

internal sealed class FakeObserver : ISystemObserver
{
    public static readonly string CorePath = Path.Combine(AppContext.BaseDirectory, "fake-xray.exe");

    public NetworkAdapter? Tun = Adapter("singbox_tun", 0x10, 50, "172.18.0.1");
    public NetworkAdapter Wifi = Adapter("Wi-Fi", 0x20, 12, "192.168.1.20");
    public int? BestIf = 50;
    public bool CoreRunning = true;
    public bool CoreEstablished = true;
    public string ServerHost = "203.0.113.10";
    public IReadOnlyList<string> TrustedApps = [];
    /// <summary>Extra core connections, e.g. a latency-test core routed through the TUN.</summary>
    public List<TcpConnection> ExtraCoreConnections = [];
    public int Captures;

    static FakeObserver()
    {
        if (!File.Exists(CorePath)) File.WriteAllText(CorePath, "fake core");
    }

    public static NetworkAdapter Adapter(string alias, ulong luid, int index, string ip, OperationalStatus status = OperationalStatus.Up) =>
        new(Guid.NewGuid(), luid, index, index, alias, alias, NetworkInterfaceType.Ethernet, status, [IPAddress.Parse(ip)], []);

    public SystemSnapshot Capture(ServiceSettings settings)
    {
        Captures++;
        var adapters = new List<NetworkAdapter> { Wifi };
        if (Tun is not null) adapters.Add(Tun);
        var tun = TunDetector.Detect(adapters, ["singbox_tun"]);
        var cores = new List<ActiveCore>();
        if (CoreRunning)
        {
            var live = CoreEstablished
                ? new List<TcpConnection> { new(42, new IPEndPoint(IPAddress.Parse("192.168.1.20"), 50000), new IPEndPoint(IPAddress.Parse("203.0.113.10"), 443), true) }
                : [];
            live.AddRange(ExtraCoreConnections);
            cores.Add(new ActiveCore(CorePath, [42], [new ServerEndpoint(ServerHost, 443, TransportProtocol.Tcp, "proxy")], live));
        }
        return new SystemSnapshot(null, adapters, tun, TunDetector.UplinkAdapters(adapters, tun.Adapter), BestIf, cores, null, TrustedApps);
    }
}

internal sealed class FakeResolver : IEndpointResolver
{
    public Dictionary<string, string[]> Map = new() { ["vpn.example.com"] = ["203.0.113.10"] };

    public IPAddress? LastBind;

    public Task<ResolutionResult> ResolveAsync(IReadOnlyList<ServerEndpoint> endpoints, IPAddress? bindAddress, CancellationToken ct)
    {
        LastBind = bindAddress;
        var list = new List<ResolvedEndpoint>();
        var warnings = new List<string>();
        foreach (var e in endpoints)
        {
            if (e.IpOrNull is { } ip) list.Add(new ResolvedEndpoint(ip, e.Port, e.Protocol));
            else if (Map.TryGetValue(e.Host, out var ips)) list.AddRange(ips.Select(i => new ResolvedEndpoint(IPAddress.Parse(i), e.Port, e.Protocol)));
            else warnings.Add($"No address for {e.Host}");
        }
        return Task.FromResult(new ResolutionResult(list, warnings));
    }
}

internal sealed class FakeProber : ITunnelProber
{
    public int Successes = 3;
    public int Calls;
    /// <summary>Tun access in effect when the probe ran (proves probe-only access).</summary>
    public Func<TunAccess?>? AccessAtProbe;
    public TunAccess? ObservedAccess;

    public Task<ProbeResult> ProbeAsync(IPAddress tunLocalAddress, CancellationToken ct)
    {
        Calls++;
        ObservedAccess = AccessAtProbe?.Invoke();
        var attempts = Enumerable.Range(0, 3).Select(i => new ProbeAttempt(new Uri($"http://p{i}/"), i < Successes, null, i < Successes ? "HTTP 204" : "timeout")).ToList();
        return Task.FromResult(new ProbeResult(attempts, 2));
    }
}

internal sealed class MemoryIntentStore : IIntentStore
{
    public ProtectionIntent Intent = ProtectionIntent.Missing;
    public readonly List<string> Log = new();
    public ProtectionIntent Load() => Intent;
    public void Save(ProtectionIntent intent)
    {
        Log.Add($"Save:{intent.DesiredProtection}");
        Intent = intent;
    }
}

internal sealed class Rig
{
    public readonly FakeFirewall Fw = new();
    public readonly FakeObserver Obs = new();
    public readonly FakeResolver Resolver = new();
    public readonly FakeProber Prober = new();
    public readonly MemoryIntentStore Intent = new();
    public ServiceSettings Settings = new();
    public readonly SecurityLog Log = new(NullLogger<SecurityLog>.Instance, null);
    public readonly ProtectionEngine Engine;

    public Rig()
    {
        var svcPath = Path.Combine(AppContext.BaseDirectory, "fake-service.exe");
        if (!File.Exists(svcPath)) File.WriteAllText(svcPath, "fake service");
        Engine = new ProtectionEngine(Fw, Obs, Resolver, Prober, Intent, () => Settings,
            new KillSwitch.Wfp.Policy.PolicyPlanner(), KillSwitch.Wfp.Policy.ExecutableVerifier.Verify(svcPath),
            new BootstrapResolver(IPAddress.Parse("1.1.1.1")), Log);
        Prober.AccessAtProbe = () => Fw.Permits?.TunAccess;
    }

    public ProtectionState State => Engine.Status.State;
}
