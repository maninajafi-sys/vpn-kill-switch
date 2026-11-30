using KillSwitch.Core.Processes;
using KillSwitch.Network;

namespace KillSwitch.Engine.Vpn;

public sealed record DetectedVpn(
    VpnProduct Product,
    IReadOnlyList<RunningProcess> Processes,
    NetworkAdapter? Adapter,
    bool CarriesInternetRoute)
{
    public string Name => Product.Name;
    public VpnKind Kind => Product.Kind;
    /// <summary>Running with an up adapter, or carrying the default route.</summary>
    public bool IsActive => CarriesInternetRoute || (Adapter?.IsUp == true && Processes.Count > 0);

    /// <summary>Processes of a dedicated tunnel client that may use the physical adapters.</summary>
    public IEnumerable<RunningProcess> TrustedProcesses => Kind == VpnKind.TunnelApp
        ? Processes.Where(p => Product.TrustedProcesses.Contains(p.Name, StringComparer.OrdinalIgnoreCase) && p.ImagePath is not null)
        : [];
}

public interface IProcessSource
{
    IReadOnlyList<RunningProcess> FindByName(params string[] names);
}

public sealed class SystemProcessSource : IProcessSource
{
    public IReadOnlyList<RunningProcess> FindByName(params string[] names) => ProcessPaths.FindByName(names);
}

/// <summary>Identifies which VPN product(s) are running and which one carries the internet route. Pure apart from the process source.</summary>
public sealed class VpnDetector(IProcessSource processes)
{
    public IReadOnlyList<DetectedVpn> Detect(IReadOnlyList<NetworkAdapter> adapters, TunDetection tun)
    {
        var result = new List<DetectedVpn>();
        var allNames = VpnCatalog.Products.SelectMany(p => p.ProcessNames).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var running = processes.FindByName(allNames);

        foreach (var product in VpnCatalog.Products)
        {
            var procs = running.Where(r => product.ProcessNames.Contains(r.Name, StringComparer.OrdinalIgnoreCase)).ToList();
            var adapter = adapters.FirstOrDefault(a => !a.IsLoopback && !TunDetector.IsHardwareLink(a) &&
                product.AdapterMarkers.Any(m => a.Alias.Contains(m, StringComparison.OrdinalIgnoreCase) ||
                                                a.Description.Contains(m, StringComparison.OrdinalIgnoreCase)));
            if (procs.Count == 0 && adapter is not { IsUp: true }) continue;

            var routed = tun.Adapter is not null && adapter is not null && adapter.Luid == tun.Adapter.Luid;
            result.Add(new DetectedVpn(product, procs, adapter, routed));
        }

        // When several match, the one carrying the route comes first.
        return result.OrderByDescending(v => v.CarriesInternetRoute).ThenByDescending(v => v.IsActive).ToList();
    }
}
