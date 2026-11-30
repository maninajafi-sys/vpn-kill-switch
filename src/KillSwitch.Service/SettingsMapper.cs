using KillSwitch.Core.Model;
using KillSwitch.Engine;
using KillSwitch.Ipc;

namespace KillSwitch.Service;

internal static class SettingsMapper
{
    public static SettingsDto ToDto(ServiceSettings s, bool callerIsAdmin) => new(
        s.AutoEnableOnV2rayNStart, s.RequireAdminForDisable, s.LogBlockedConnections, s.AllowPrivateEndpoints,
        s.EnableBootTimeFilters, s.V2rayNDirectory, s.TunInterfaceName, s.DohUrl, s.ManualCorePath,
        s.ManualEndpoints.Select(e => new ManualEndpointDto(e.Host, e.Port, e.Protocol.ToString())).ToList(),
        callerIsAdmin, s.TrustedAppPaths, s.IpMonitorEnabled, s.VpnAppFullAccess, s.ProtectedApps);

    /// <summary>Applies GUI-editable fields onto the current settings; everything else is preserved.</summary>
    public static ServiceSettings Apply(ServiceSettings current, SettingsDto dto) => current with
    {
        AutoEnableOnV2rayNStart = dto.AutoEnableOnV2rayNStart,
        RequireAdminForDisable = dto.RequireAdminForDisable,
        LogBlockedConnections = dto.LogBlockedConnections,
        AllowPrivateEndpoints = dto.AllowPrivateEndpoints,
        EnableBootTimeFilters = dto.EnableBootTimeFilters,
        V2rayNDirectory = Blank(dto.V2rayNDirectory),
        TunInterfaceName = Blank(dto.TunInterfaceName),
        DohUrl = string.IsNullOrWhiteSpace(dto.DohUrl) ? current.DohUrl : dto.DohUrl.Trim(),
        ManualCorePath = Blank(dto.ManualCorePath),
        TrustedAppPaths = dto.TrustedAppPaths?.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()).ToList() ?? current.TrustedAppPaths,
        IpMonitorEnabled = dto.IpMonitorEnabled ?? current.IpMonitorEnabled,
        VpnAppFullAccess = dto.VpnAppFullAccess ?? current.VpnAppFullAccess,
        ProtectedApps = dto.ProtectedApps?.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim().Trim('"')).ToList() ?? current.ProtectedApps,
        ManualEndpoints = dto.ManualEndpoints
            .Select(e => new ManualEndpoint(e.Host.Trim(), e.Port, Enum.Parse<TransportProtocol>(e.Protocol, ignoreCase: true)))
            .ToList(),
    };

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
