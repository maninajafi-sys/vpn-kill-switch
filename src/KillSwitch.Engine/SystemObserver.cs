using KillSwitch.Core.Model;
using KillSwitch.Core.Processes;
using KillSwitch.Engine.Vpn;
using KillSwitch.Network;
using KillSwitch.V2rayN;
using Microsoft.Extensions.Logging;

namespace KillSwitch.Engine;

/// <summary>A running core whose configuration names server endpoints.</summary>
public sealed record ActiveCore(string ExecutablePath, IReadOnlyList<int> Pids, IReadOnlyList<ServerEndpoint> Endpoints, IReadOnlyList<TcpConnection> Live);

public sealed record SystemSnapshot(
    V2rayNSnapshot? V2rayN,
    IReadOnlyList<NetworkAdapter> Adapters,
    TunDetection Tun,
    IReadOnlyList<NetworkAdapter> Uplinks,
    int? BestInterfaceIndexV4,
    IReadOnlyList<ActiveCore> Cores,
    IReadOnlyList<DetectedVpn>? Vpns = null,
    IReadOnlyList<string>? TrustedTunnelAppPaths = null)
{
    public IReadOnlyList<DetectedVpn> DetectedVpns => Vpns ?? [];
    public IReadOnlyList<string> TrustedApps => TrustedTunnelAppPaths ?? [];
}

public interface ISystemObserver
{
    SystemSnapshot Capture(ServiceSettings settings);
}

/// <summary>Collects facts only. No decisions, no side effects.</summary>
public sealed class SystemObserver(
    INetworkInventory inventory,
    IRoutingInspector routing,
    ITcpConnectionTable tcp,
    ILoggerFactory loggers,
    IProcessSource? processSource = null) : ISystemObserver
{
    private readonly VpnDetector _vpnDetector = new(processSource ?? new SystemProcessSource());

    public SystemSnapshot Capture(ServiceSettings settings)
    {
        var locator = new V2rayNLocator(new V2rayNOptions { InstallDirectory = settings.V2rayNDirectory }, loggers.CreateLogger<V2rayNLocator>());
        var v2 = locator.Discover();

        var adapters = inventory.GetAdapters();
        var best = routing.BestInterfaceIndex(RoutingInspector.ReferenceV4);

        // Names from v2rayN's config only apply while one of its cores runs; otherwise detect any VPN by route.
        IEnumerable<string> names = settings.TunInterfaceName is { } n ? [n]
            : v2 is not null && v2.Cores.Any(c => c.IsRunning) ? v2.ExpectedTunNames()
            : [];
        var tun = TunDetector.Detect(adapters, names.ToList(), best);
        var uplinks = TunDetector.UplinkAdapters(adapters, tun.Adapter);

        var cores = new List<ActiveCore>();
        if (v2 is not null)
        {
            foreach (var g in v2.ActiveEndpoints().GroupBy(x => x.Core.Path, StringComparer.OrdinalIgnoreCase))
            {
                var core = g.First().Core;
                cores.Add(new ActiveCore(core.Path, core.RunningPids, g.Select(x => x.Endpoint).Distinct().ToList(),
                    core.RunningPids.SelectMany(tcp.GetConnections).ToList()));
            }
        }

        if (settings.ManualCorePath is { } manual && settings.ManualEndpoints.Count > 0)
        {
            var pids = ProcessPaths.FindByName(Path.GetFileNameWithoutExtension(manual))
                .Where(p => string.Equals(p.ImagePath, manual, StringComparison.OrdinalIgnoreCase))
                .Select(p => p.Pid).ToList();
            if (pids.Count > 0)
            {
                var eps = settings.ManualEndpoints.Select(m => new ServerEndpoint(m.Host, m.Port, m.Protocol, "manual")).ToList();
                cores.RemoveAll(c => string.Equals(c.ExecutablePath, manual, StringComparison.OrdinalIgnoreCase));
                cores.Add(new ActiveCore(manual, pids, eps, pids.SelectMany(tcp.GetConnections).ToList()));
            }
        }

        var vpns = _vpnDetector.Detect(adapters, tun);
        var trusted = vpns.SelectMany(v => v.TrustedProcesses)
            .Select(p => p.ImagePath!)
            .Where(TrustedLocations.IsProtectedLocation)
            .Concat(settings.TrustedAppPaths)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new SystemSnapshot(v2, adapters, tun, uplinks, best, cores, vpns, trusted);
    }
}

/// <summary>
/// A process name alone proves nothing (anyone can name a file "wireguard.exe"). Auto-trust only applies to
/// executables in locations that only Administrators can write.
/// </summary>
public static class TrustedLocations
{
    private static readonly string[] Roots =
    [
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        Environment.GetFolderPath(Environment.SpecialFolder.Windows),
    ];

    public static bool IsProtectedLocation(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) return false;
        var full = Path.GetFullPath(path);
        return Roots.Where(r => !string.IsNullOrEmpty(r))
            .Any(r => full.StartsWith(r.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));
    }
}
