using System.Net.Sockets;
using KillSwitch.Core.Intent;
using KillSwitch.Core.Model;
using KillSwitch.Engine.Dns;
using KillSwitch.Network;
using KillSwitch.Wfp;
using KillSwitch.Wfp.Model;
using KillSwitch.Wfp.Policy;

namespace KillSwitch.Engine;

public enum ProtectionState { Disabled, Initializing, Protected, VpnDisconnected, Reconnecting, Error }

public sealed record NetworkInfo(
    string? CorePath,
    IReadOnlyList<string> Endpoints,
    string? TunAlias,
    ulong? TunLuid,
    int? TunIndex,
    IReadOnlyList<string> Uplinks,
    string? V2rayNDirectory,
    bool? V2rayNGuiRunning,
    string? ActiveVpn = null,
    IReadOnlyList<string>? DetectedVpns = null);

public sealed record EngineStatus(
    ProtectionState State,
    bool ProtectionActive,
    DateTimeOffset LastTransitionUtc,
    string? Detail,
    TunnelAssessment? Tunnel,
    NetworkInfo? Network,
    FirewallStatus? Firewall,
    TunAccess TunAccess,
    IReadOnlyList<int> CorePids);

public sealed record CommandResult(bool Ok, string? Error, EngineStatus Status);

/// <summary>
/// The protection state machine. All operations are serialized by one gate, so network callbacks,
/// timers and IPC commands can never interleave.
///
/// Invariants (see SECURITY-POLICY.md):
/// <list type="bullet">
/// <item>Persistent blocks are only removed by <see cref="DisableAsync"/> (explicit user OFF).</item>
/// <item>Any failure ⇒ drop permits (more closed), keep blocks, state ERROR.</item>
/// <item>PROTECTED only after a passing probe through the TUN adapter (requirement 8).</item>
/// <item>Before the tunnel is verified, only the service itself may use TUN (to run the probe).</item>
/// </list>
/// </summary>
public sealed class ProtectionEngine
{
    private int _probeFailStreak;
    private readonly HashSet<string> _seenWarnings = new(StringComparer.Ordinal);

    private bool FirstSeen(string message)
    {
        lock (_seenWarnings)
        {
            if (_seenWarnings.Count > 500) _seenWarnings.Clear();
            return _seenWarnings.Add(message);
        }
    }

    private readonly IKillSwitchFirewall _fw;
    private readonly ISystemObserver _observer;
    private readonly IEndpointResolver _resolver;
    private readonly ITunnelProber _prober;
    private readonly IIntentStore _intent;
    private readonly Func<ServiceSettings> _settings;
    private readonly PolicyPlanner _planner;
    private readonly VerifiedExecutable _serviceExe;
    private readonly BootstrapResolver? _bootstrap;
    private readonly SecurityLog _log;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private bool _active;
    private DynamicPolicy? _lastPolicy;
    private EngineStatus _status;

    public ProtectionEngine(
        IKillSwitchFirewall firewall,
        ISystemObserver observer,
        IEndpointResolver resolver,
        ITunnelProber prober,
        IIntentStore intent,
        Func<ServiceSettings> settings,
        PolicyPlanner planner,
        VerifiedExecutable serviceExecutable,
        BootstrapResolver? bootstrapResolver,
        SecurityLog log,
        TimeProvider? time = null)
    {
        _fw = firewall;
        _observer = observer;
        _resolver = resolver;
        _prober = prober;
        _intent = intent;
        _settings = settings;
        _planner = planner;
        _serviceExe = serviceExecutable;
        _bootstrap = bootstrapResolver;
        _log = log;
        _time = time ?? TimeProvider.System;
        _status = new EngineStatus(ProtectionState.Disabled, false, _time.GetUtcNow(), "Starting", null, null, null, TunAccess.None, []);
    }

    public EngineStatus Status => Volatile.Read(ref _status);

    /// <summary>How long until the next periodic re-evaluation.</summary>
    public TimeSpan NextDelay => Status.State switch
    {
        ProtectionState.Protected => TimeSpan.FromSeconds(30),
        ProtectionState.Initializing => TimeSpan.FromSeconds(1),
        ProtectionState.Reconnecting or ProtectionState.VpnDisconnected => TimeSpan.FromSeconds(5),
        ProtectionState.Error => TimeSpan.FromSeconds(10),
        _ => TimeSpan.FromSeconds(10), // Disabled: observe only, for the dashboard
    };

    // ------------------------------------------------------------------ commands

    public Task<CommandResult> StartupAsync(CancellationToken ct) => Serialized(async () =>
    {
        var intent = _intent.Load();
        var owned = _fw.GetStatus().Filters.Count > 0;
        var action = StartupPolicy.Decide(intent.DesiredProtection, owned);
        _log.Info(SecurityCategory.Service, $"Service started. Intent={intent.DesiredProtection} ({intent.Reason}); filters present={owned}; action={action}.");

        switch (action)
        {
            case StartupAction.None:
                _active = false;
                Transition(ProtectionState.Disabled, "Kill switch is off.");
                break;

            case StartupAction.InstallBaseline:
                _active = true;
                Transition(ProtectionState.Initializing, "Restoring protection after restart.");
                InstallBaseline();
                await EvaluateCore("startup", ct);
                break;

            case StartupAction.KeepAndBuildPermits:
                _active = true;
                if (intent.DesiredProtection == DesiredProtection.Unknown)
                    _log.Warning(SecurityCategory.Service, "Intent file missing or invalid while filters exist; staying protected (fail-closed).");
                Transition(ProtectionState.Initializing, "Existing protection detected.");
                await EvaluateCore("startup", ct);
                break;

            case StartupAction.KeepOrphanedAndReportError:
                _active = false;
                Transition(ProtectionState.Error,
                    "Intent is OFF but kill switch filters are still present. Direct internet stays blocked. " +
                    "Turn the kill switch OFF again or run KillSwitch.Recovery to remove them.");
                break;
        }
        return Result(true, null);
    }, ct);

    public Task<CommandResult> EnableAsync(string user, CancellationToken ct) => Serialized(async () =>
    {
        _intent.Save(new ProtectionIntent(DesiredProtection.On, _time.GetUtcNow(), user, "User enabled"));
        _active = true;
        _log.Info(SecurityCategory.State, $"Kill switch ON requested by {user}.");
        Transition(ProtectionState.Initializing, "Installing firewall baseline.");
        InstallBaseline();
        await EvaluateCore("enable", ct);
        return Result(true, null);
    }, ct);

    /// <summary>The ONLY path that removes persistent blocks. DISABLED is shown only after verified removal.</summary>
    public Task<CommandResult> DisableAsync(string user, CancellationToken ct) => Serialized(() =>
    {
        _intent.Save(new ProtectionIntent(DesiredProtection.Off, _time.GetUtcNow(), user, "User disabled"));
        _active = false;
        _lastPolicy = null;
        _log.Info(SecurityCategory.State, $"Kill switch OFF requested by {user}.");

        var result = _fw.DisableAll();
        if (result.Verified)
        {
            _log.Info(SecurityCategory.Firewall, $"Removed {result.RemovedFilters} filter(s); removal verified.");
            Transition(ProtectionState.Disabled, "Kill switch is off. Normal network access restored.");
            return Task.FromResult(Result(true, null));
        }

        var msg = $"{result.RemainingFilters.Count} filter(s) could not be removed; direct internet may still be blocked. Run KillSwitch.Recovery.";
        _log.Critical(SecurityCategory.Firewall, msg);
        Transition(ProtectionState.Error, msg);
        return Task.FromResult(Result(false, msg));
    }, ct);

    public Task<CommandResult> ReevaluateAsync(string reason, CancellationToken ct) => Serialized(async () =>
    {
        if (_active) await EvaluateCore(reason, ct);
        else ObserveOnly();
        return Result(true, null);
    }, ct);

    /// <summary>While OFF: refresh what the dashboard shows (detected VPN, adapters). Never touches the firewall.</summary>
    private void ObserveOnly()
    {
        var snap = _observer.Capture(_settings());
        var tun = snap.Tun.Adapter;
        var active = snap.DetectedVpns.FirstOrDefault(v => v.CarriesInternetRoute) ?? snap.DetectedVpns.FirstOrDefault(v => v.IsActive);
        var network = new NetworkInfo(
            snap.Cores.FirstOrDefault()?.ExecutablePath ?? snap.TrustedApps.FirstOrDefault(),
            snap.Cores.SelectMany(c => c.Endpoints).Select(e => e.ToString()).Distinct().ToList(),
            tun?.Alias, tun?.Luid, tun?.IPv4Index,
            snap.Uplinks.Select(u => u.Alias).ToList(),
            snap.V2rayN?.InstallDirectory, snap.V2rayN?.GuiRunning,
            active?.Name,
            snap.DetectedVpns.Select(v => $"{v.Name}{(v.CarriesInternetRoute ? " (routing internet)" : v.IsActive ? " (active)" : " (running)")}").ToList());
        var s = Status;
        Volatile.Write(ref _status, s with { Network = network, CorePids = snap.Cores.SelectMany(c => c.Pids).Distinct().ToList() });
    }

    // ------------------------------------------------------------------ evaluation

    private void InstallBaseline()
    {
        var r = _fw.EnableBaseline();
        _log.Info(SecurityCategory.Firewall, $"Persistent block baseline verified ({r.PersistentFilters} filters, boot-time: {r.BootTimeInstalled}).");
        if (!r.BootTimeInstalled)
            _log.Warning(SecurityCategory.Firewall, "Boot-time filters not installed; the window before BFE starts is not covered.");
    }

    private async Task EvaluateCore(string reason, CancellationToken ct)
    {
        var settings = _settings();

        // 1. Blocks first: repair if anything removed them.
        var fwStatus = _fw.GetStatus();
        if (!fwStatus.BaselineComplete)
        {
            _log.Critical(SecurityCategory.Firewall, "Block baseline incomplete (tampered or failed); reinstalling.");
            InstallBaseline();
        }

        // 2. Facts.
        var snap = _observer.Capture(settings);
        var uplinks = snap.Uplinks.Select(a => a.Luid).ToList();
        var tun = snap.Tun.Adapter;

        // 3. Keep bootstrap DNS reachable for the service before resolving names.
        var basePolicy = new DynamicPolicy
        {
            PhysicalInterfaceLuids = uplinks,
            ServiceExecutable = _serviceExe,
            Resolver = uplinks.Count > 0 ? _bootstrap : null,
            Cores = uplinks.Count > 0 ? _lastPolicy?.Cores ?? [] : [],
            TrustedTunnelApps = uplinks.Count > 0 ? _lastPolicy?.TrustedTunnelApps ?? [] : [],
            TunInterfaceLuid = _lastPolicy?.TunInterfaceLuid is { } l && tun?.Luid == l ? l : null,
            TunAccess = _lastPolicy?.TunInterfaceLuid is { } l2 && tun?.Luid == l2 ? _lastPolicy.TunAccess : TunAccess.None,
        };
        Apply(basePolicy, "network refresh");

        // 4. Core grants.
        var grants = new List<CoreGrant>();
        var anyTcp = false;
        var established = false;
        var endpointsText = new List<string>();
        foreach (var core in snap.Cores)
        {
            VerifiedExecutable exe;
            try
            {
                exe = ExecutableVerifier.Verify(core.ExecutablePath, settings.PinnedCoreHashes.GetValueOrDefault(core.ExecutablePath));
            }
            catch (Exception ex) when (ex is Wfp.Engine.PolicyValidationException or IOException or UnauthorizedAccessException)
            {
                _log.Critical(SecurityCategory.Vpn, $"Core {core.ExecutablePath} rejected: {ex.Message}");
                continue;
            }

            var resolution = await _resolver.ResolveAsync(core.Endpoints, BootstrapBindAddress(snap), ct);
            foreach (var w in resolution.Warnings) _log.Warning(SecurityCategory.Dns, w);

            var rec = EndpointReconciler.Reconcile(resolution.Resolved, core.Live);
            // Log each distinct note/endpoint once; the core retries every few seconds.
            foreach (var n in rec.Notes) if (FirstSeen(n)) _log.Warning(SecurityCategory.Vpn, n);
            foreach (var u in rec.UnexpectedLiveConnections)
            {
                var msg = $"Core connected to unconfigured endpoint {u}; not permitted.";
                if (FirstSeen(msg)) _log.Warning(SecurityCategory.Connection, msg);
            }

            var eps = new List<CoreEndpoint>();
            foreach (var r in rec.Allowed)
            {
                var ep = new CoreEndpoint(r.Address, r.Port, r.Protocol == TransportProtocol.Tcp ? IpProtocol.Tcp : IpProtocol.Udp);
                if (_planner.TryValidateEndpoint(ep, out var why)) eps.Add(ep);
                else _log.Warning(SecurityCategory.Vpn, $"Endpoint refused: {why}");
            }
            if (eps.Count == 0) continue;

            grants.Add(new CoreGrant(exe, eps));
            endpointsText.AddRange(eps.Select(e => e.ToString()));
            if (eps.Any(e => e.Protocol == IpProtocol.Tcp))
            {
                anyTcp = true;
                established |= core.Live.Any(c => c.Established &&
                    eps.Any(e => e.Protocol == IpProtocol.Tcp && e.Port == c.Remote.Port &&
                                 Normalize(e.Address).Equals(Normalize(c.Remote.Address))));
            }
        }

        // 4b. Dedicated tunnel clients (WireGuard, OpenVPN, commercial apps) in admin-only locations.
        var trustedApps = new List<VerifiedExecutable>();
        var trustedPaths = snap.TrustedApps.ToList();
        if (settings.VpnAppFullAccess)
        {
            // The VPN client itself must be able to reach any server (new config, new IP, subscription update).
            trustedPaths.AddRange(snap.Cores.Select(c => c.ExecutablePath));
            if (snap.V2rayN?.InstallDirectory is { } dir && File.Exists(Path.Combine(dir, "v2rayN.exe")))
                trustedPaths.Add(Path.Combine(dir, "v2rayN.exe"));
            foreach (var c in snap.V2rayN?.Cores ?? [])
                if (c.IsRunning) trustedPaths.Add(c.Path);
        }
        foreach (var path in trustedPaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                trustedApps.Add(ExecutableVerifier.Verify(path, settings.PinnedCoreHashes.GetValueOrDefault(path)));
            }
            catch (Exception ex) when (ex is Wfp.Engine.PolicyValidationException or IOException or UnauthorizedAccessException)
            {
                _log.Warning(SecurityCategory.Vpn, $"Tunnel app {path} not trusted: {ex.Message}");
            }
        }

        var policy = basePolicy with
        {
            Cores = uplinks.Count > 0 ? grants : [],
            TrustedTunnelApps = uplinks.Count > 0 ? trustedApps : [],
        };
        var active = snap.DetectedVpns.FirstOrDefault(v => v.CarriesInternetRoute) ?? snap.DetectedVpns.FirstOrDefault(v => v.IsActive);
        var network = new NetworkInfo(
            grants.FirstOrDefault()?.Executable.FullPath ?? trustedApps.FirstOrDefault()?.FullPath ?? snap.Cores.FirstOrDefault()?.ExecutablePath,
            endpointsText, tun?.Alias, tun?.Luid, tun?.IPv4Index,
            snap.Uplinks.Select(u => u.Alias).ToList(),
            snap.V2rayN?.InstallDirectory, snap.V2rayN?.GuiRunning,
            active?.Name,
            snap.DetectedVpns.Select(v => $"{v.Name}{(v.CarriesInternetRoute ? " (routing internet)" : v.IsActive ? " (active)" : " (running)")}").ToList());
        var pids = snap.Cores.SelectMany(c => c.Pids).Distinct().ToList();

        foreach (var v in snap.DetectedVpns.Where(v => v.Kind == Vpn.VpnKind.ProxyCore && v.CarriesInternetRoute && v.Name != "v2rayN" && grants.Count == 0))
            _log.Warning(SecurityCategory.Vpn, $"{v.Name} is routing internet traffic but its server endpoints are unknown. Add them under Settings > Manual configuration, or the tunnel cannot reconnect while protected.");

        // 5. Tunnel assessment without probe.
        var coreAlive = snap.Cores.Count > 0 || trustedApps.Count > 0 || (active?.IsActive ?? false);
        var observation = new TunnelObservation(snap.Tun, snap.BestInterfaceIndexV4, coreAlive, anyTcp ? established : null, null);
        var pre = TunnelHealthEvaluator.Evaluate(observation);

        // A misidentified "TUN" (really the uplink) carries ALL of the core's server connections. A real TUN can
        // carry some core-process connections too (v2rayN's latency-test cores route through it), so only refuse
        // when no established core connection uses any other adapter.
        bool OnTun(TcpConnection l) => tun!.Addresses.Any(a => Normalize(a).Equals(Normalize(l.Local.Address)));
        var coreConns = snap.Cores.SelectMany(c => c.Live).Where(l => l.Established && !System.Net.IPAddress.IsLoopback(l.Local.Address)).ToList();
        if (pre.Verdict != TunnelVerdict.Down && tun is not null &&
            coreConns.Count > 0 && coreConns.Any(OnTun) && !coreConns.Any(l => !OnTun(l)))
        {
            pre = new TunnelAssessment(TunnelVerdict.Down,
                [$"Adapter {tun.Alias} carries the core's own server connection; it is not a tunnel. Refusing to treat it as TUN."]);
            _log.Critical(SecurityCategory.Vpn, pre.Failures[0]);
        }

        if (pre.Verdict == TunnelVerdict.Down)
        {
            Apply(policy with { TunInterfaceLuid = null, TunAccess = TunAccess.None }, "tunnel down");
            Transition(ProtectionState.VpnDisconnected, string.Join(" ", pre.Failures), pre, network, pids);
            return;
        }

        // 6. Probe. While re-checking an already verified tunnel, keep access; otherwise service-only.
        var keepAll = Status.State == ProtectionState.Protected && _lastPolicy?.TunAccess == TunAccess.All && _lastPolicy.TunInterfaceLuid == tun!.Luid;
        Apply(policy with { TunInterfaceLuid = tun!.Luid, TunAccess = keepAll ? TunAccess.All : TunAccess.ServiceProbeOnly }, "probe");

        ProbeResult? probe = null;
        if (tun.FirstIPv4 is { } tunIp)
        {
            probe = await _prober.ProbeAsync(tunIp, ct);
            foreach (var a in probe.Attempts.Where(a => !a.Success))
                _log.Warning(SecurityCategory.Vpn, $"Probe {a.Target.Host} failed: {a.Detail}");
        }

        var assessment = TunnelHealthEvaluator.Evaluate(observation with { Probe = probe });
        if (assessment.IsVerified)
        {
            _probeFailStreak = 0;
            Apply(policy with { TunInterfaceLuid = tun.Luid, TunAccess = TunAccess.All }, "tunnel verified");
            Transition(ProtectionState.Protected, $"Tunnel verified through {tun.Alias} ({probe!.Successes}/{probe.Attempts.Count} probes).", assessment, network, pids);
        }
        else if (keepAll && ++_probeFailStreak < 3)
        {
            // A slow VPN can miss one probe round; the adapter is still the routed TUN (checked above),
            // so keep it open and re-check soon instead of cutting everyone off.
            _log.Warning(SecurityCategory.Vpn, $"Probe round failed ({_probeFailStreak}/3) while protected; re-checking.");
        }
        else
        {
            _probeFailStreak = 0;
            Apply(policy with { TunInterfaceLuid = tun.Luid, TunAccess = TunAccess.ServiceProbeOnly }, "tunnel not verified");
            Transition(ProtectionState.Reconnecting, string.Join(" ", assessment.Failures), assessment, network, pids);
        }
    }

    private void Apply(DynamicPolicy policy, string why)
    {
        // While the tunnel is not verified the VPN client may need Windows DNS to find its server again.
        policy = policy with { AllowSystemDns = _settings().AllowSystemDnsWhileReconnecting && policy.TunAccess != TunAccess.All && policy.PhysicalInterfaceLuids.Count > 0 };
        if (_fw.ApplyDynamicPermits(policy))
        {
            var cores = policy.Cores.Sum(c => c.Endpoints.Count);
            _log.Info(SecurityCategory.Firewall,
                $"Permits updated ({why}): TUN={policy.TunAccess}{(policy.TunInterfaceLuid is { } l ? $" luid 0x{l:X}" : "")}, " +
                $"core endpoints={cores}, tunnel apps={policy.TrustedTunnelApps.Count}, uplinks={policy.PhysicalInterfaceLuids.Count}, " +
                $"bootstrap DNS={(policy.Resolver is null ? "no" : "yes")}.");
        }
        _lastPolicy = policy;
    }

    /// <summary>
    /// The bootstrap DoH permit is restricted to physical adapters, but while a TUN default route exists
    /// an unbound socket would leave through TUN (and be blocked). Bind to a physical IPv4 address instead,
    /// preferring an adapter with a gateway.
    /// </summary>
    private static System.Net.IPAddress? BootstrapBindAddress(SystemSnapshot snap) =>
        snap.Uplinks.OrderByDescending(u => u.Gateways.Count > 0).Select(u => u.FirstIPv4).FirstOrDefault(a => a is not null);

    private static System.Net.IPAddress Normalize(System.Net.IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;

    // ------------------------------------------------------------------ plumbing

    private async Task<CommandResult> Serialized(Func<Task<CommandResult>> body, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            return await body();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Fail closed: drop every permit, keep blocks, report.
            _log.Error(SecurityCategory.Service, $"Operation failed: {ex.GetType().Name}: {ex.Message}");
            try
            {
                _fw.ClearDynamicPermits();
                _log.Warning(SecurityCategory.Firewall, "All permits removed after failure; blocks remain.");
            }
            catch (Exception inner)
            {
                _log.Critical(SecurityCategory.Firewall, $"Could not clear permits: {inner.Message}");
            }
            _lastPolicy = null;
            Transition(ProtectionState.Error, ex.Message);
            return Result(false, ex.Message);
        }
        finally
        {
            _gate.Release();
        }
    }

    private void Transition(ProtectionState state, string? detail, TunnelAssessment? tunnel = null, NetworkInfo? network = null, IReadOnlyList<int>? pids = null)
    {
        var old = Status;
        FirewallStatus? fw = null;
        try { fw = _fw.GetStatus(); } catch (Exception) { /* status only */ }

        var changed = old.State != state;
        var next = new EngineStatus(state, _active, changed ? _time.GetUtcNow() : old.LastTransitionUtc, detail,
            tunnel ?? (state is ProtectionState.Disabled ? null : old.Tunnel),
            network ?? old.Network, fw, _lastPolicy?.TunAccess ?? TunAccess.None, pids ?? old.CorePids);
        Volatile.Write(ref _status, next);

        if (changed)
        {
            var severity = state switch
            {
                ProtectionState.Protected or ProtectionState.Disabled or ProtectionState.Initializing => Severity.Info,
                ProtectionState.Error => Severity.Error,
                _ => Severity.Warning,
            };
            _log.Record(severity, SecurityCategory.State, $"{old.State} → {state}: {detail}");
        }
    }

    private CommandResult Result(bool ok, string? error) => new(ok, error, Status);
}
