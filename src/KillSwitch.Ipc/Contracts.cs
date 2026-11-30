using System.Text.Json;
using System.Text.Json.Serialization;

namespace KillSwitch.Ipc;

public static class PipeNames
{
    public const string Control = "V2rayNKillSwitch.Control";
}

public enum IpcCommand { GetStatus, Enable, Disable, GetSettings, UpdateSettings, SetGhostMode, RefreshPublicIp }

public sealed record IpcRequest(
    IpcCommand Command,
    long SinceEventSeq = 0,
    SettingsDto? Settings = null,
    bool GhostEnable = false,
    bool GhostAlignTimeZone = false);

public sealed record IpHistoryDto(DateTimeOffset TimeUtc, string Ip, string? Country);

public sealed record PublicIpDto(
    string? Ip,
    string? Country,
    string? City,
    string? Org,
    string? TimeZone,
    bool? TimeZoneMatches,
    int Changes,
    DateTimeOffset MonitorStartedUtc,
    DateTimeOffset? LastCheckedUtc,
    string? Warning,
    IReadOnlyList<IpHistoryDto> History);

public sealed record GhostItemDto(string Description, bool Applied);

public sealed record GhostDto(bool Enabled, bool AlignTimeZone, IReadOnlyList<GhostItemDto> Items);

public sealed record IpcResponse(bool Ok, string? Error, StatusDto? Status, SettingsDto? Settings = null, bool RestartRequired = false);

public sealed record ManualEndpointDto(string Host, ushort Port, string Protocol);

/// <summary>Service settings editable from the GUI. Changes affecting permitted traffic require Administrator.</summary>
public sealed record SettingsDto(
    bool AutoEnableOnV2rayNStart,
    bool RequireAdminForDisable,
    bool LogBlockedConnections,
    bool AllowPrivateEndpoints,
    bool EnableBootTimeFilters,
    string? V2rayNDirectory,
    string? TunInterfaceName,
    string DohUrl,
    string? ManualCorePath,
    IReadOnlyList<ManualEndpointDto> ManualEndpoints,
    bool CallerIsAdmin = false,
    IReadOnlyList<string>? TrustedAppPaths = null,
    bool? IpMonitorEnabled = null,
    bool? VpnAppFullAccess = null,
    IReadOnlyList<string>? ProtectedApps = null);

public sealed record StatusDto(
    string State,
    bool ProtectionActive,
    DateTimeOffset LastTransitionUtc,
    string? Detail,
    bool TunnelVerified,
    IReadOnlyList<string> TunnelFailures,
    string TunAccess,
    NetworkDto? Network,
    FirewallDto? Firewall,
    IReadOnlyList<EventDto> Events,
    long LatestEventSeq,
    PublicIpDto? PublicIp = null,
    GhostDto? Ghost = null);

public sealed record NetworkDto(
    string? CorePath,
    IReadOnlyList<string> Endpoints,
    string? TunAlias,
    string? TunLuid,
    int? TunIndex,
    IReadOnlyList<string> Uplinks,
    string? V2rayNDirectory,
    bool? V2rayNGuiRunning,
    string? ActiveVpn = null,
    IReadOnlyList<string>? DetectedVpns = null);

/// <summary>IPv4/IPv6/DNS protection is derived from the persistent baseline being complete.</summary>
public sealed record FirewallDto(bool BaselineComplete, int PersistentFilters, int BootTimeFilters, int DynamicFilters)
{
    public bool Ipv4Protected => BaselineComplete;
    public bool Ipv6Protected => BaselineComplete;
    public bool DnsProtected => BaselineComplete;
}

public sealed record EventDto(long Seq, DateTimeOffset TimeUtc, string Severity, string Category, string Message);

public static class IpcJson
{
    public const int MaxMessageBytes = 1024 * 1024;

    public static readonly JsonSerializerOptions Options = new()
    {
        Converters = { new JsonStringEnumConverter() },
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };
}
