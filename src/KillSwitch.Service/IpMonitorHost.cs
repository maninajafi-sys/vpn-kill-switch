using KillSwitch.Engine;
using KillSwitch.Engine.PublicIp;
using KillSwitch.Engine.Privacy;

namespace KillSwitch.Service;

/// <summary>
/// Checks the public IP every minute while traffic can flow (PROTECTED, or kill switch OFF),
/// logs every change, warns when changes are frequent, and feeds the exit time zone to Ghost mode.
/// </summary>
internal sealed class IpMonitorHost(
    ProtectionEngine engine,
    PublicIpMonitor monitor,
    IPublicIpSource source,
    GhostMode ghost,
    StatusMapper mapper,
    SettingsHolder settings,
    SecurityLog log) : BackgroundService
{
    private readonly SemaphoreSlim _now = new(0, 1);
    private bool _warned;

    public void RefreshNow()
    {
        try { _now.Release(); } catch (SemaphoreFullException) { }
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), ct);
        while (!ct.IsCancellationRequested)
        {
            try { await CheckAsync(ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { log.Warning(SecurityCategory.Vpn, $"Public IP check failed: {ex.Message}"); }
            await _now.WaitAsync(TimeSpan.FromSeconds(60), ct);
        }
    }

    private async Task CheckAsync(CancellationToken ct)
    {
        monitor.WarningThreshold = settings.Current.IpChangeWarningThreshold;
        if (!settings.Current.IpMonitorEnabled) return;
        var state = engine.Status.State;
        if (state is not (ProtectionState.Protected or ProtectionState.Disabled)) return; // traffic is blocked anyway

        var obs = await source.GetAsync(ct);
        if (obs is null) return;
        mapper.LastIpCheckUtc = obs.TimeUtc;

        var previous = monitor.Record(obs);
        var where = string.Join(", ", new[] { obs.City, obs.Country }.Where(s => !string.IsNullOrEmpty(s)));
        if (previous is not null)
            log.Warning(SecurityCategory.Vpn, $"Public IP changed: {previous.Address} → {obs.Address}{(where.Length > 0 ? $" ({where})" : "")}. Changes so far: {monitor.Changes}.");
        else if (monitor.History.Count == 1)
            log.Info(SecurityCategory.Vpn, $"Public IP: {obs.Address}{(where.Length > 0 ? $" ({where})" : "")}{(obs.Org is null ? "" : $", {obs.Org}")}.");

        if (monitor.Warning is { } w && !_warned)
        {
            _warned = true;
            log.Warning(SecurityCategory.Vpn, w);
        }

        if (state is ProtectionState.Protected or ProtectionState.Disabled) ghost.OnExitTimeZone(obs.TimeZone);
    }
}
