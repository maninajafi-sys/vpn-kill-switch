using KillSwitch.Engine;
using KillSwitch.Engine.PublicIp;
using KillSwitch.Engine.Privacy;
using KillSwitch.Ipc;

namespace KillSwitch.Service;

internal sealed class StatusMapper(SecurityLog log, PublicIpMonitor ipMonitor, GhostMode ghost)
{
    public DateTimeOffset? LastIpCheckUtc { get; set; }

    public StatusDto ToDto(EngineStatus s, long sinceSeq)
    {
        var ip = ipMonitor.Current;
        return new StatusDto(
            s.State.ToString(),
            s.ProtectionActive,
            s.LastTransitionUtc,
            s.Detail,
            s.Tunnel?.IsVerified ?? false,
            s.Tunnel?.Failures ?? [],
            s.TunAccess.ToString(),
            s.Network is { } n
                ? new NetworkDto(n.CorePath, n.Endpoints, n.TunAlias, n.TunLuid is { } l ? $"0x{l:X}" : null, n.TunIndex, n.Uplinks,
                    n.V2rayNDirectory, n.V2rayNGuiRunning, n.ActiveVpn, n.DetectedVpns)
                : null,
            s.Firewall is { } f ? new FirewallDto(f.BaselineComplete, f.Persistent, f.BootTime, f.Dynamic) : null,
            log.Since(sinceSeq).Select(e => new EventDto(e.Seq, e.TimeUtc, e.Severity.ToString(), e.Category.ToString(), e.Message)).ToList(),
            log.LatestSeq,
            new PublicIpDto(ip?.Address.ToString(), ip?.Country, ip?.City, ip?.Org, ip?.TimeZone,
                PublicIpMonitor.TimeZoneMatches(ip?.TimeZone, TimeZoneInfo.Local),
                ipMonitor.Changes, ipMonitor.StartedUtc, LastIpCheckUtc, ipMonitor.Warning,
                ipMonitor.History.TakeLast(50).Select(h => new IpHistoryDto(h.TimeUtc, h.Address.ToString(), h.Country)).ToList()),
            new GhostDto(ghost.State.Enabled, ghost.State.AlignTimeZone,
                ghost.Items().Select(i => new GhostItemDto(i.Description, i.Applied)).ToList()));
    }
}
