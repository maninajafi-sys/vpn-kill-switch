using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;
using KillSwitch.Wfp.Policy;
using Microsoft.Extensions.Logging;

namespace KillSwitch.Wfp;

public sealed record BaselineResult(int PersistentFilters, bool BootTimeInstalled);

public sealed record FirewallStatus(
    bool ProviderExists,
    bool SubLayerExists,
    bool BaselineComplete,
    IReadOnlyList<OwnedFilter> Filters)
{
    public int Persistent => Filters.Count(f => f.Lifetime == FilterLifetime.Persistent);
    public int BootTime => Filters.Count(f => f.Lifetime == FilterLifetime.BootTime);
    public int Dynamic => Filters.Count(f => f.Lifetime == FilterLifetime.Dynamic);
}

/// <summary>
/// High-level, thread-safe firewall API.
/// <list type="bullet">
/// <item>Blocks are persistent: they survive service crash, service stop and reboot.</item>
/// <item>Permits are dynamic: they vanish with the service's session (fail-closed).</item>
/// <item>Only <see cref="DisableAll"/> removes persistent filters — never <see cref="Dispose"/>.</item>
/// </list>
/// </summary>
public interface IKillSwitchFirewall : IDisposable
{
    BaselineResult EnableBaseline();
    /// <returns>false when the requested permits are already in place (no WFP change).</returns>
    bool ApplyDynamicPermits(DynamicPolicy policy);
    void ClearDynamicPermits();
    PurgeResult DisableAll();
    FirewallStatus GetStatus();
}

public sealed class KillSwitchFirewall : IKillSwitchFirewall
{
    private readonly IWfpEngineFactory _factory;
    private readonly PolicyPlanner _planner;
    private readonly ILogger _log;
    private readonly object _gate = new();
    private IWfpEngine? _dynamic;
    private List<ulong> _dynamicIds = new();
    private HashSet<Guid> _dynamicKeys = new();

    public KillSwitchFirewall(IWfpEngineFactory factory, PolicyPlanner planner, ILogger<KillSwitchFirewall> logger)
    {
        _factory = factory;
        _planner = planner;
        _log = logger;
    }

    /// <summary>
    /// ON, step 1: atomically install the persistent block baseline and verify it.
    /// Additive only: existing filters are never removed here (only <see cref="DisableAll"/> removes),
    /// so a failure can never leave the system less protected than before.
    /// </summary>
    public BaselineResult EnableBaseline()
    {
        lock (_gate)
        {
            var specs = _planner.BuildBaseline();
            var persistent = specs.Where(s => s.Lifetime == FilterLifetime.Persistent).ToList();
            var boot = specs.Where(s => s.Lifetime == FilterLifetime.BootTime).ToList();

            using var eng = _factory.OpenStatic();
            var added = 0;
            Transactions.Run(eng, () =>
            {
                eng.EnsureProviderAndSubLayer();
                var present = eng.EnumerateOwnedFilters().Select(f => f.Key).ToHashSet();
                foreach (var s in persistent.Where(s => !present.Contains(s.Key)))
                {
                    eng.AddFilter(s);
                    added++;
                }
            });
            _log.LogInformation("Baseline committed: {Added} of {Count} persistent filter(s) added.", added, persistent.Count);

            var bootInstalled = false;
            if (boot.Count > 0)
            {
                try
                {
                    Transactions.Run(eng, () =>
                    {
                        var present = eng.EnumerateOwnedFilters().Select(f => f.Key).ToHashSet();
                        foreach (var s in boot.Where(s => !present.Contains(s.Key)))
                            eng.AddFilter(s);
                    });
                    bootInstalled = true;
                }
                catch (WfpException ex)
                {
                    // Persistent protection is already committed; boot-time only narrows the pre-BFE window.
                    _log.LogWarning(ex, "Boot-time filters could not be installed; pre-BFE window is not covered.");
                }
            }

            var present = eng.EnumerateOwnedFilters().Select(f => f.Key).ToHashSet();
            var missing = persistent.Where(s => !present.Contains(s.Key)).Select(s => s.Name).ToList();
            if (missing.Count > 0)
                throw new VerificationFailedException("Baseline verification failed; missing: " + string.Join(", ", missing));
            if (bootInstalled && !boot.All(s => present.Contains(s.Key)))
            {
                _log.LogWarning("Boot-time filters committed but not all are visible in enumeration.");
                bootInstalled = false;
            }

            _log.LogInformation("Baseline verified (boot-time: {Boot}).", bootInstalled);
            return new BaselineResult(persistent.Count, bootInstalled);
        }
    }

    /// <summary>
    /// Atomically replaces all dynamic permits. Refuses to add permits unless the persistent
    /// block baseline is verified present. On any failure the dynamic session is dropped,
    /// which removes every permit (fail-closed).
    /// </summary>
    public bool ApplyDynamicPermits(DynamicPolicy policy)
    {
        lock (_gate)
        {
            var specs = _planner.BuildDynamic(policy); // validation happens before touching WFP
            var keys = specs.Select(s => s.Key).ToHashSet();
            if (_dynamic is not null && keys.SetEquals(_dynamicKeys))
                return false;
            EnsureBaselinePresent();
            try
            {
                _dynamic ??= _factory.OpenDynamic();
                var newIds = new List<ulong>(specs.Count);
                Transactions.Run(_dynamic, () =>
                {
                    foreach (var id in _dynamicIds)
                        _dynamic.DeleteFilter(id);
                    foreach (var s in specs)
                        newIds.Add(_dynamic.AddFilter(s));
                });
                _dynamicIds = newIds;
                _dynamicKeys = keys;
                _log.LogInformation("Dynamic permits applied: {Count} filter(s).", newIds.Count);
                return true;
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Applying dynamic permits failed; dropping all permits (fail-closed).");
                DropDynamicSession();
                throw;
            }
        }
    }

    /// <summary>Removes every permit; blocks remain. Used when the tunnel is lost.</summary>
    public void ClearDynamicPermits()
    {
        lock (_gate)
        {
            DropDynamicSession();
            _log.LogInformation("Dynamic permits cleared.");
        }
    }

    /// <summary>
    /// Intentional OFF: removes every object owned by this product and verifies the removal.
    /// Callers must show DISABLED only when <see cref="PurgeResult.Verified"/> is true.
    /// </summary>
    public PurgeResult DisableAll()
    {
        lock (_gate)
        {
            DropDynamicSession();
            using var eng = _factory.OpenStatic();
            return FirewallPurger.Purge(eng, _log);
        }
    }

    public FirewallStatus GetStatus()
    {
        lock (_gate)
        {
            using var eng = _factory.OpenStatic();
            var filters = eng.EnumerateOwnedFilters();
            return new FirewallStatus(eng.ProviderExists(), eng.SubLayerExists(), IsBaselineComplete(filters), filters);
        }
    }

    private void EnsureBaselinePresent()
    {
        using var eng = _factory.OpenStatic();
        if (!IsBaselineComplete(eng.EnumerateOwnedFilters()))
            throw new VerificationFailedException("Persistent block baseline is not present; refusing to add permits.");
    }

    private bool IsBaselineComplete(IReadOnlyList<OwnedFilter> filters)
    {
        var present = filters.Where(f => f.Lifetime == FilterLifetime.Persistent).Select(f => f.Key).ToHashSet();
        return _planner.BuildBaseline()
            .Where(s => s.Lifetime == FilterLifetime.Persistent)
            .All(s => present.Contains(s.Key));
    }

    private void DropDynamicSession()
    {
        // Closing the dynamic session makes BFE delete all of its filters.
        _dynamic?.Dispose();
        _dynamic = null;
        _dynamicIds = new List<ulong>();
        _dynamicKeys = new HashSet<Guid>();
    }

    /// <summary>
    /// Releases the dynamic session only. Persistent blocks intentionally remain:
    /// service stop/crash must never be treated as an intentional OFF.
    /// </summary>
    public void Dispose()
    {
        lock (_gate)
            DropDynamicSession();
    }
}
