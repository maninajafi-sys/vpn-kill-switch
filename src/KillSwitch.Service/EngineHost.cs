using System.Diagnostics;
using KillSwitch.Core.Processes;
using KillSwitch.Engine;
using KillSwitch.Network;
using KillSwitch.Wfp;
using KillSwitch.Wfp.NetEvents;

namespace KillSwitch.Service;

/// <summary>
/// Drives the engine: startup, network events, core process exits, v2rayN start (optional auto-enable)
/// and periodic re-validation. Events only set a signal; the engine serializes the actual work.
/// On service stop only the dynamic session is released — persistent blocks stay (stop ≠ OFF).
/// </summary>
internal sealed class EngineHost(
    ProtectionEngine engine,
    INetworkChangeMonitor monitor,
    IKillSwitchFirewall firewall,
    SettingsHolder settings,
    SecurityLog log,
    ILoggerFactory loggers,
    ILogger<EngineHost> logger) : BackgroundService
{
    private readonly SemaphoreSlim _signal = new(0, 1);
    private readonly HashSet<int> _watchedPids = new();
    private string _pendingReason = "timer";
    private bool? _v2rayNWasRunning;
    private BlockedConnectionReporter? _reporter;
    private NetEventMonitor? _netEvents;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await engine.StartupAsync(ct);

        monitor.Changed += kind => Signal($"network:{kind}");
        try { monitor.Start(); }
        catch (Exception ex) { log.Error(SecurityCategory.Service, $"Network change notifications unavailable: {ex.Message}"); }

        StartBlockedConnectionLogging();
        _ = Task.Run(() => WatchV2rayNStartsAsync(ct), ct);

        while (!ct.IsCancellationRequested)
        {
            WatchCoreProcesses(ct);
            string reason;
            if (await _signal.WaitAsync(engine.NextDelay, ct))
            {
                reason = Interlocked.Exchange(ref _pendingReason, "timer");
                await Task.Delay(TimeSpan.FromMilliseconds(400), ct); // coalesce bursts of notifications
                if (_signal.CurrentCount > 0) await _signal.WaitAsync(0, ct);
            }
            else
            {
                reason = "timer";
            }
            await engine.ReevaluateAsync(reason, ct);
        }
    }

    private void StartBlockedConnectionLogging()
    {
        if (!settings.Current.LogBlockedConnections) return;
        try
        {
            _reporter = new BlockedConnectionReporter(log, firewall);
            _netEvents = new NetEventMonitor(_reporter.OwnedBlockFilterIds, _reporter.OnBlocked, loggers.CreateLogger<NetEventMonitor>());
            _netEvents.Start();
            log.Info(SecurityCategory.Service, "Logging of blocked direct connections is enabled.");
        }
        catch (Exception ex)
        {
            log.Warning(SecurityCategory.Service, $"Blocked-connection logging unavailable: {ex.Message}");
        }
    }

    /// <summary>
    /// Auto-enable on the v2rayN start EDGE only (not-running → running). If the user turns protection
    /// OFF while v2rayN keeps running, it stays OFF until v2rayN is started again.
    /// </summary>
    private async Task WatchV2rayNStartsAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var running = ProcessPaths.FindByName("v2rayN").Count > 0;
                var started = _v2rayNWasRunning == false && running;
                _v2rayNWasRunning = running;
                if (started)
                {
                    log.Info(SecurityCategory.Vpn, "v2rayN started.");
                    if (settings.Current.AutoEnableOnV2rayNStart && !engine.Status.ProtectionActive)
                        await engine.EnableAsync("auto: v2rayN started", ct);
                    else
                        Signal("v2rayN started");
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { logger.LogDebug(ex, "v2rayN watcher error."); }
            await Task.Delay(TimeSpan.FromSeconds(3), ct).ContinueWith(_ => { }, TaskScheduler.Default);
        }
    }

    private void Signal(string reason)
    {
        Volatile.Write(ref _pendingReason, reason);
        try { _signal.Release(); }
        catch (SemaphoreFullException) { /* already pending */ }
    }

    private void WatchCoreProcesses(CancellationToken ct)
    {
        foreach (var pid in engine.Status.CorePids)
        {
            lock (_watchedPids)
                if (!_watchedPids.Add(pid)) continue;
            try
            {
                var p = Process.GetProcessById(pid);
                _ = p.WaitForExitAsync(ct).ContinueWith(_ =>
                {
                    lock (_watchedPids) _watchedPids.Remove(pid);
                    p.Dispose();
                    if (!ct.IsCancellationRequested)
                    {
                        log.Warning(SecurityCategory.Vpn, $"VPN core process {pid} exited.");
                        Signal("core exited");
                    }
                }, TaskScheduler.Default);
            }
            catch (ArgumentException)
            {
                lock (_watchedPids) _watchedPids.Remove(pid);
                Signal("core exited");
            }
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        log.Info(SecurityCategory.Service, "Service stopping. Persistent blocks remain in place; runtime permits are released.");
        monitor.Dispose();
        _netEvents?.Dispose();
        _reporter?.Dispose();
        await base.StopAsync(cancellationToken);
        firewall.Dispose(); // dynamic session only — never a purge
        logger.LogInformation("Stopped.");
    }
}
