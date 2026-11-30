using KillSwitch.Wfp.Model;

namespace KillSwitch.Wfp.Engine;

public sealed record OwnedFilter(ulong Id, Guid Key, string Name, FilterLifetime Lifetime, FilterAction Action);

/// <summary>
/// Thin abstraction over one WFP engine session. Every method only ever touches objects that
/// carry the configured provider/sublayer identity.
/// </summary>
public interface IWfpEngine : IDisposable
{
    bool IsDynamicSession { get; }

    void BeginTransaction();
    void CommitTransaction();
    void AbortTransaction();

    void EnsureProviderAndSubLayer();
    bool ProviderExists();
    bool SubLayerExists();
    /// <summary>Returns false when the object does not exist. Never throws for "in use"; returns false.</summary>
    bool TryDeleteSubLayer();
    bool TryDeleteProvider();

    ulong AddFilter(FilterSpec spec);
    void DeleteFilter(ulong id);

    /// <summary>All filters whose provider OR sublayer is ours, from every session.</summary>
    IReadOnlyList<OwnedFilter> EnumerateOwnedFilters();
}

public interface IWfpEngineFactory
{
    IWfpEngine OpenStatic();
    IWfpEngine OpenDynamic();
}

public sealed record WfpIdentity(Guid ProviderKey, Guid SubLayerKey, ushort SubLayerWeight, string DisplayName)
{
    /// <summary>
    /// The single ownership rule used by enumeration, OFF and recovery: a filter is ours only if
    /// its provider OR its sublayer is ours. Nothing else is ever deleted.
    /// </summary>
    public bool IsOwned(Guid? filterProviderKey, Guid filterSubLayerKey) =>
        filterProviderKey == ProviderKey || filterSubLayerKey == SubLayerKey;

    public static WfpIdentity Product { get; } = new(
        Core.KillSwitchIds.ProviderKey, Core.KillSwitchIds.SubLayerKey,
        Core.KillSwitchIds.SubLayerWeight, Core.KillSwitchIds.ProductName);
}
