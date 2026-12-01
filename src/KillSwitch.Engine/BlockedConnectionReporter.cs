using System.Collections.Concurrent;
using KillSwitch.Wfp;
using KillSwitch.Wfp.NetEvents;

namespace KillSwitch.Engine;

/// <summary>
/// Aggregates WFP drop events from our filters into rate-limited security log entries
/// ("Blocked direct connection: app.exe → ip:port (×N) [full path]").
/// </summary>
public sealed class BlockedConnectionReporter : IDisposable
{
    private readonly SecurityLog _log;
    private readonly IKillSwitchFirewall _fw;
    private readonly ConcurrentDictionary<(string App, string Remote, ushort Port, byte Proto), int> _counts = new();
    private readonly Timer _flush;
    private IReadOnlySet<ulong> _owned = new HashSet<ulong>();
    private DateTimeOffset _ownedAt = DateTimeOffset.MinValue;
    private readonly object _ownedGate = new();

    public BlockedConnectionReporter(SecurityLog log, IKillSwitchFirewall fw, TimeSpan? window = null)
    {
        _log = log;
        _fw = fw;
        var w = window ?? TimeSpan.FromSeconds(10);
        _flush = new Timer(_ => Flush(), null, w, w);
    }

    /// <summary>Filter IDs of our blocks, refreshed at most every 15 s (opening WFP per event would be too costly).</summary>
    public IReadOnlySet<ulong> OwnedBlockFilterIds()
    {
        lock (_ownedGate)
        {
            if (DateTimeOffset.UtcNow - _ownedAt > TimeSpan.FromSeconds(15))
            {
                try
                {
                    _owned = _fw.GetStatus().Filters.Where(f => f.Action == Wfp.Model.FilterAction.Block).Select(f => f.Id).ToHashSet();
                }
                catch (Exception) { /* keep previous set */ }
                _ownedAt = DateTimeOffset.UtcNow;
            }
            return _owned;
        }
    }

    public void OnBlocked(BlockedConnection c)
    {
        var key = (c.Application ?? "system", c.Remote?.ToString() ?? "?", c.RemotePort, c.Protocol);
        _counts.AddOrUpdate(key, 1, (_, n) => n + 1);
    }

    internal void Flush()
    {
        foreach (var key in _counts.Keys.ToList())
        {
            if (!_counts.TryRemove(key, out var n)) continue;
            var proto = key.Proto switch { 6 => "TCP", 17 => "UDP", 1 => "ICMP", 58 => "ICMPv6", 0 => "", _ => key.Proto.ToString() };
            _log.Warning(SecurityCategory.Connection,
                ($"Blocked direct connection: {Path.GetFileName(key.App)} → {key.Remote}{(key.Port > 0 ? $":{key.Port}" : "")} {proto}{(n > 1 ? $" (×{n})" : "")}".TrimEnd() +
                 (key.App.Contains('\\') ? $"  [{key.App}]" : "")));
        }
    }

    public void Dispose()
    {
        _flush.Dispose();
        Flush();
    }
}
