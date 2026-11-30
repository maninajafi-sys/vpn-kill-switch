using KillSwitch.Wfp.Engine;
using Microsoft.Extensions.Logging;

namespace KillSwitch.Wfp;

public sealed record PurgeResult(
    int RemovedFilters,
    IReadOnlyList<OwnedFilter> RemainingFilters,
    bool SubLayerRemoved,
    bool ProviderRemoved)
{
    /// <summary>True only when no filter owned by this product remains. Only then may DISABLED be shown.</summary>
    public bool Verified => RemainingFilters.Count == 0;
}

/// <summary>
/// Verified removal of every object owned by this product. Shared by intentional OFF and emergency recovery.
/// Touches only filters whose provider or sublayer is ours.
/// </summary>
public static class FirewallPurger
{
    public static PurgeResult Purge(IWfpEngine engine, ILogger logger)
    {
        var owned = engine.EnumerateOwnedFilters();
        logger.LogInformation("Purge: {Count} owned filter(s) found.", owned.Count);

        if (owned.Count > 0)
        {
            Transactions.Run(engine, () =>
            {
                foreach (var f in owned)
                    engine.DeleteFilter(f.Id);
            });
        }

        bool subRemoved = false, provRemoved = false;
        try
        {
            Transactions.Run(engine, () =>
            {
                subRemoved = engine.TryDeleteSubLayer();
                provRemoved = engine.TryDeleteProvider();
            });
        }
        catch (WfpException ex)
        {
            // Non-critical: an empty provider/sublayer enforces nothing.
            logger.LogWarning(ex, "Purge: could not remove provider/sublayer.");
        }

        var remaining = engine.EnumerateOwnedFilters();
        if (remaining.Count == 0)
            logger.LogInformation("Purge verified: zero owned filters remain.");
        else
            logger.LogCritical("Purge NOT verified: {Count} owned filter(s) remain: {Names}",
                remaining.Count, string.Join(", ", remaining.Select(r => r.Name)));

        return new PurgeResult(owned.Count, remaining, subRemoved, provRemoved);
    }
}

internal static class Transactions
{
    /// <summary>Runs <paramref name="body"/> atomically: commit on success, abort on any failure.</summary>
    public static void Run(IWfpEngine engine, Action body)
    {
        engine.BeginTransaction();
        try
        {
            body();
            engine.CommitTransaction();
        }
        catch
        {
            try { engine.AbortTransaction(); }
            catch { /* the original exception is more relevant */ }
            throw;
        }
    }
}
