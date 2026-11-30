namespace KillSwitch.Network;

public enum TunMatchKind { None, ByConfiguredName, ByRoute, ByHeuristic, Ambiguous }

public sealed record TunDetection(TunMatchKind Kind, NetworkAdapter? Adapter, IReadOnlyList<NetworkAdapter> Candidates, string Reason);

/// <summary>
/// Picks the TUN adapter. Pure. Prefers the exact name from the running core configuration.
/// When only heuristics apply and more than one adapter matches, returns Ambiguous (no adapter):
/// the caller must then stay closed instead of guessing.
/// </summary>
public static class TunDetector
{
    /// <summary>Alias/description fragments of tunnel adapters created by common VPN clients.</summary>
    public static readonly string[] HeuristicMarkers =
    [
        "wintun", "sing-box", "singbox", "xray", "tun", "wireguard", "tap-windows", "openvpn", "nordlynx",
        "protonvpn", "cloudflare warp", "anyconnect", "fortinet", "clash", "mihomo", "hiddify", "nekoray",
        "outline", "psiphon", "windscribe", "mullvad", "expressvpn", "surfshark", "wan miniport", "ppp",
    ];

    /// <summary>
    /// Generic selection for any VPN: when no name is configured, the tunnel is the virtual adapter that
    /// Windows actually routes internet traffic through. Falls back to name heuristics otherwise.
    /// </summary>
    public static TunDetection Detect(IReadOnlyList<NetworkAdapter> adapters, IEnumerable<string> configuredNames, int? bestInterfaceIndexV4)
    {
        var names = configuredNames.Where(n => !string.IsNullOrWhiteSpace(n)).ToList();
        if (names.Count == 0 && bestInterfaceIndexV4 is { } best)
        {
            var routed = adapters.FirstOrDefault(a => a.IPv4Index == best && a.IsUp && !a.IsLoopback && !IsHardwareLink(a));
            if (routed is not null)
                return new TunDetection(TunMatchKind.ByRoute, routed, [routed], $"Internet is routed through virtual adapter '{routed.Alias}'.");
        }
        return Detect(adapters, names);
    }

    // IANA ifType values of real hardware links. A TUN adapter (Wintun: IF_TYPE_PROP_VIRTUAL = 53) is never one of these.
    private static readonly HashSet<int> HardwareIfTypes = [6 /* Ethernet */, 71 /* 802.11 */, 243 /* WWANPP */, 244 /* WWANPP2 */];

    /// <summary>
    /// True when the adapter is a physical link by IfType. Guards against a mistyped or malicious TUN name
    /// pointing at Wi-Fi/Ethernet: granting "TUN" access to a physical adapter would be a full leak.
    /// </summary>
    public static bool IsHardwareLink(NetworkAdapter a) => HardwareIfTypes.Contains(a.IfType);

    public static TunDetection Detect(IReadOnlyList<NetworkAdapter> adapters, IEnumerable<string> configuredNames)
    {
        var names = configuredNames.Where(n => !string.IsNullOrWhiteSpace(n)).ToList();
        var physicalNamed = adapters.Where(a => IsHardwareLink(a) && names.Any(n => string.Equals(a.Alias, n, StringComparison.OrdinalIgnoreCase))).ToList();
        if (physicalNamed.Count > 0)
            return new TunDetection(TunMatchKind.None, null, [], $"Configured TUN name '{physicalNamed[0].Alias}' belongs to a physical adapter; refused.");
        adapters = adapters.Where(a => !IsHardwareLink(a)).ToList();
        var byName = adapters.Where(a => names.Any(n => string.Equals(a.Alias, n, StringComparison.OrdinalIgnoreCase))).ToList();
        if (byName.Count == 1)
            return new TunDetection(TunMatchKind.ByConfiguredName, byName[0], byName, $"Alias matches configured name '{byName[0].Alias}'.");
        if (byName.Count > 1)
            return new TunDetection(TunMatchKind.Ambiguous, null, byName, "Several adapters share the configured TUN name.");
        if (names.Count > 0)
            return new TunDetection(TunMatchKind.None, null, [], $"No adapter named {string.Join("/", names)}.");

        var heuristic = adapters
            .Where(a => !a.IsLoopback && HeuristicMarkers.Any(m =>
                a.Alias.Contains(m, StringComparison.OrdinalIgnoreCase) ||
                a.Description.Contains(m, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        return heuristic.Count switch
        {
            0 => new TunDetection(TunMatchKind.None, null, [], "No TUN-like adapter found."),
            1 => new TunDetection(TunMatchKind.ByHeuristic, heuristic[0], heuristic, "Single TUN-like adapter (heuristic)."),
            _ => new TunDetection(TunMatchKind.Ambiguous, null, heuristic, "Multiple TUN-like adapters; configure the name manually."),
        };
    }

    /// <summary>
    /// Adapters the core may use to reach its server: every up, non-loopback adapter except the TUN.
    /// Inclusive on purpose: core permits are already restricted to exact server IP/port/protocol/app,
    /// so an extra interface cannot leak other traffic, while a missing one would break reconnection.
    /// </summary>
    public static IReadOnlyList<NetworkAdapter> UplinkAdapters(IReadOnlyList<NetworkAdapter> adapters, NetworkAdapter? tun) =>
        adapters.Where(a => a.IsUp && !a.IsLoopback && (tun is null || a.Luid != tun.Luid)).ToList();
}
