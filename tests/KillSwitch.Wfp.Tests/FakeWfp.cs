using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;

namespace KillSwitch.Wfp.Tests;

internal sealed record FakeFilter(OwnedFilter Filter, FakeEngine? Owner, Guid? ProviderKey, Guid SubLayerKey);

/// <summary>
/// In-memory model of BFE with transactional semantics, dynamic-session cleanup and
/// filters belonging to other software (Windows Firewall, antivirus, other VPNs).
/// </summary>
internal sealed class FakeBfe
{
    public readonly WfpIdentity Identity = WfpIdentity.Product;
    public readonly Dictionary<ulong, FakeFilter> Filters = new();
    public bool Provider, SubLayer;
    public ulong NextId = 1000;
    /// <summary>Fail the Nth AddFilter call (1-based) across all sessions; 0 = never.</summary>
    public int FailOnAdd;
    public int AddCalls;
    /// <summary>Simulate filters that cannot be deleted (verification failure).</summary>
    public bool IgnoreDeletes;

    public IEnumerable<FakeFilter> Owned => Filters.Values.Where(f => Identity.IsOwned(f.ProviderKey, f.SubLayerKey));
    public IEnumerable<FakeFilter> Foreign => Filters.Values.Where(f => !Identity.IsOwned(f.ProviderKey, f.SubLayerKey));

    public void AddForeign(string name, Guid? provider, Guid subLayer, FilterLifetime lifetime = FilterLifetime.Persistent)
    {
        var id = NextId++;
        Filters[id] = new FakeFilter(new OwnedFilter(id, Guid.NewGuid(), name, lifetime, FilterAction.Block), null, provider, subLayer);
    }
}

internal sealed class FakeFactory(FakeBfe bfe) : IWfpEngineFactory
{
    public List<FakeEngine> Dynamic { get; } = new();
    public IWfpEngine OpenStatic() => new FakeEngine(bfe, false);
    public IWfpEngine OpenDynamic()
    {
        var e = new FakeEngine(bfe, true);
        Dynamic.Add(e);
        return e;
    }
}

internal sealed class FakeEngine(FakeBfe bfe, bool dynamic) : IWfpEngine
{
    private Dictionary<ulong, FakeFilter>? _snapshot;
    private (bool, bool) _snapshotObjects;
    public bool IsDynamicSession => dynamic;

    public void BeginTransaction()
    {
        _snapshot = new(bfe.Filters);
        _snapshotObjects = (bfe.Provider, bfe.SubLayer);
    }

    public void CommitTransaction() => _snapshot = null;

    public void AbortTransaction()
    {
        bfe.Filters.Clear();
        foreach (var kv in _snapshot!) bfe.Filters[kv.Key] = kv.Value;
        (bfe.Provider, bfe.SubLayer) = _snapshotObjects;
        _snapshot = null;
    }

    public void EnsureProviderAndSubLayer() => (bfe.Provider, bfe.SubLayer) = (true, true);
    public bool ProviderExists() => bfe.Provider;
    public bool SubLayerExists() => bfe.SubLayer;

    public bool TryDeleteSubLayer()
    {
        // Like WFP: a sublayer still referenced by any filter is "in use".
        var ok = bfe.SubLayer && !bfe.Filters.Values.Any(f => f.SubLayerKey == bfe.Identity.SubLayerKey);
        if (ok) bfe.SubLayer = false;
        return ok;
    }

    public bool TryDeleteProvider()
    {
        var ok = bfe.Provider && !bfe.SubLayer && !bfe.Filters.Values.Any(f => f.ProviderKey == bfe.Identity.ProviderKey);
        if (ok) bfe.Provider = false;
        return ok;
    }

    public ulong AddFilter(FilterSpec spec)
    {
        if ((spec.Lifetime == FilterLifetime.Dynamic) != dynamic)
            throw new InvalidOperationException("lifetime/session mismatch");
        bfe.AddCalls++;
        if (bfe.FailOnAdd != 0 && bfe.AddCalls == bfe.FailOnAdd)
            throw new WfpException("FwpmFilterAdd0", 0x80320009);
        if (bfe.Filters.Values.Any(f => f.Filter.Key == spec.Key))
            throw new WfpException("FwpmFilterAdd0", 0x80320009); // FWP_E_ALREADY_EXISTS, like WFP
        var id = bfe.NextId++;
        bfe.Filters[id] = new FakeFilter(new OwnedFilter(id, spec.Key, spec.Name, spec.Lifetime, spec.Action),
            dynamic ? this : null, bfe.Identity.ProviderKey, bfe.Identity.SubLayerKey);
        return id;
    }

    public void DeleteFilter(ulong id)
    {
        if (!bfe.IgnoreDeletes) bfe.Filters.Remove(id);
    }

    public IReadOnlyList<OwnedFilter> EnumerateOwnedFilters() => bfe.Owned.Select(f => f.Filter).ToList();

    /// <summary>Same as a real dynamic session closing (or the owning process crashing).</summary>
    public void Dispose()
    {
        if (!dynamic) return;
        foreach (var id in bfe.Filters.Where(kv => kv.Value.Owner == this).Select(kv => kv.Key).ToList())
            bfe.Filters.Remove(id);
    }
}
