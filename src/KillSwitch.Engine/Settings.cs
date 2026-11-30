using System.Text.Json;
using System.Text.Json.Serialization;
using KillSwitch.Core;
using KillSwitch.Core.Model;

namespace KillSwitch.Engine;

public sealed record ManualEndpoint(string Host, ushort Port, TransportProtocol Protocol);

/// <summary>Service configuration. Stored in %ProgramData% (SYSTEM/Administrators write, Users read).</summary>
public sealed record ServiceSettings
{
    /// <summary>Manual v2rayN directory when auto-detection fails.</summary>
    public string? V2rayNDirectory { get; init; }
    /// <summary>Exact TUN adapter alias; overrides names found in the core config.</summary>
    public string? TunInterfaceName { get; init; }

    /// <summary>DoH endpoint with an IP-literal host (no DNS needed to reach it).</summary>
    public string DohUrl { get; init; } = "https://1.1.1.1/dns-query";

    public bool AllowPrivateEndpoints { get; init; }
    public bool EnableBootTimeFilters { get; init; } = true;

    public IReadOnlyList<string>? ProbeUrls { get; init; }
    public int ProbeRequiredSuccesses { get; init; } = 2;

    /// <summary>Optional SHA-256 pins per core path. Mismatch ⇒ no permit (fail-closed).</summary>
    public Dictionary<string, string> PinnedCoreHashes { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Manual fallback: core executable + endpoints when parsing cannot determine them.</summary>
    public string? ManualCorePath { get; init; }
    public IReadOnlyList<ManualEndpoint> ManualEndpoints { get; init; } = [];

    /// <summary>When true, only Administrators may turn the kill switch OFF over IPC.</summary>
    public bool RequireAdminForDisable { get; init; }

    /// <summary>Turn protection ON when v2rayN starts (only on the start edge; an OFF made while v2rayN runs is respected).</summary>
    public bool AutoEnableOnV2rayNStart { get; init; }

    /// <summary>Log connections dropped by our filters (WFP net events). Opt-in until verified on target builds.</summary>
    public bool LogBlockedConnections { get; init; }

    /// <summary>Extra tunnel clients an administrator explicitly trusts (own process may use physical adapters).</summary>
    public IReadOnlyList<string> TrustedAppPaths { get; init; } = [];

    /// <summary>
    /// VPN client processes (v2rayN, its cores) may use the physical network freely so they can connect to any
    /// server/config. Trade-off: their own "direct" routes are not blocked.
    /// </summary>
    public bool VpnAppFullAccess { get; init; } = true;

    /// <summary>
    /// While the tunnel is down/reconnecting, let Windows DNS (port 53) reach the network so the VPN client can
    /// resolve its server. Trade-off: DNS queries made in that window are visible to the ISP; app traffic stays blocked.
    /// </summary>
    public bool AllowSystemDnsWhileReconnecting { get; init; } = true;

    /// <summary>Per-app mode: when non-empty, only these executables are blocked off the tunnel; others are untouched.</summary>
    public IReadOnlyList<string> ProtectedApps { get; init; } = [];

    /// <summary>Watch the public IP and count changes.</summary>
    public bool IpMonitorEnabled { get; init; } = true;
    public int IpChangeWarningThreshold { get; init; } = 3;
}

public interface ISettingsStore
{
    ServiceSettings Load();
    void Save(ServiceSettings settings);
}

/// <summary>Thread-safe current settings with atomic persistence.</summary>
public sealed class SettingsHolder(ISettingsStore store, ServiceSettings initial)
{
    private ServiceSettings _current = initial;
    public ServiceSettings Current => Volatile.Read(ref _current);

    public void Update(ServiceSettings next)
    {
        store.Save(next);
        Volatile.Write(ref _current, next);
    }
}

/// <summary>
/// Who may change what. Anything that influences which traffic is permitted (paths, adapter names,
/// endpoints, resolver, who may turn OFF) requires Administrator; convenience options do not.
/// </summary>
public static class SettingsAuthorization
{
    public static IReadOnlyList<string> AdminOnlyChanges(ServiceSettings current, ServiceSettings next)
    {
        var changes = new List<string>();
        if (current.V2rayNDirectory != next.V2rayNDirectory) changes.Add(nameof(ServiceSettings.V2rayNDirectory));
        if (current.TunInterfaceName != next.TunInterfaceName) changes.Add(nameof(ServiceSettings.TunInterfaceName));
        if (current.DohUrl != next.DohUrl) changes.Add(nameof(ServiceSettings.DohUrl));
        if (current.AllowPrivateEndpoints != next.AllowPrivateEndpoints) changes.Add(nameof(ServiceSettings.AllowPrivateEndpoints));
        if (current.EnableBootTimeFilters != next.EnableBootTimeFilters) changes.Add(nameof(ServiceSettings.EnableBootTimeFilters));
        if (current.ManualCorePath != next.ManualCorePath) changes.Add(nameof(ServiceSettings.ManualCorePath));
        if (!current.ManualEndpoints.SequenceEqual(next.ManualEndpoints)) changes.Add(nameof(ServiceSettings.ManualEndpoints));
        if (current.RequireAdminForDisable != next.RequireAdminForDisable) changes.Add(nameof(ServiceSettings.RequireAdminForDisable));
        if (!(current.ProbeUrls ?? []).SequenceEqual(next.ProbeUrls ?? [])) changes.Add(nameof(ServiceSettings.ProbeUrls));
        if (current.ProbeRequiredSuccesses != next.ProbeRequiredSuccesses) changes.Add(nameof(ServiceSettings.ProbeRequiredSuccesses));
        if (current.LogBlockedConnections != next.LogBlockedConnections) changes.Add(nameof(ServiceSettings.LogBlockedConnections));
        if (current.VpnAppFullAccess != next.VpnAppFullAccess) changes.Add(nameof(ServiceSettings.VpnAppFullAccess));
        if (!current.ProtectedApps.SequenceEqual(next.ProtectedApps, StringComparer.OrdinalIgnoreCase)) changes.Add(nameof(ServiceSettings.ProtectedApps));
        if (!current.TrustedAppPaths.SequenceEqual(next.TrustedAppPaths, StringComparer.OrdinalIgnoreCase)) changes.Add(nameof(ServiceSettings.TrustedAppPaths));
        if (!current.PinnedCoreHashes.OrderBy(k => k.Key).SequenceEqual(next.PinnedCoreHashes.OrderBy(k => k.Key)))
            changes.Add(nameof(ServiceSettings.PinnedCoreHashes));
        return changes;
    }

    /// <summary>Settings read only at service start.</summary>
    public static bool RequiresRestart(ServiceSettings current, ServiceSettings next) =>
        current.DohUrl != next.DohUrl ||
        current.AllowPrivateEndpoints != next.AllowPrivateEndpoints ||
        current.EnableBootTimeFilters != next.EnableBootTimeFilters ||
        current.LogBlockedConnections != next.LogBlockedConnections ||
        !(current.ProbeUrls ?? []).SequenceEqual(next.ProbeUrls ?? []) ||
        current.ProbeRequiredSuccesses != next.ProbeRequiredSuccesses;
}

public sealed class SettingsStore(string? directory = null) : ISettingsStore
{
    internal static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    public string FilePath { get; } = Path.Combine(directory ?? KillSwitchIds.DataDirectory, "settings.json");

    /// <summary>Missing file ⇒ defaults. Corrupt file ⇒ exception (the service stays in its current, closed state).</summary>
    public ServiceSettings Load() =>
        File.Exists(FilePath)
            ? JsonSerializer.Deserialize<ServiceSettings>(File.ReadAllText(FilePath), Json) ?? new ServiceSettings()
            : new ServiceSettings();

    public void Save(ServiceSettings settings)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(settings, Json));
        File.Move(tmp, FilePath, overwrite: true);
    }
}
