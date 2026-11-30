using System.Net;
using KillSwitch.Core.Model;

namespace KillSwitch.Network;

public sealed record Reconciliation(
    IReadOnlyList<ResolvedEndpoint> Allowed,
    IReadOnlyList<IPEndPoint> UnexpectedLiveConnections,
    IReadOnlyList<string> Notes);

/// <summary>
/// Combines configured endpoints (already resolved to IPs) with what the core process is actually
/// connected to. Never adds an endpoint that is not in the configuration.
/// </summary>
public static class EndpointReconciler
{
    public static Reconciliation Reconcile(IReadOnlyList<ResolvedEndpoint> configured, IReadOnlyList<TcpConnection> live)
    {
        var notes = new List<string>();
        var established = live.Where(c => c.Established && !IPAddress.IsLoopback(c.Remote.Address))
            .Select(c => new IPEndPoint(Normalize(c.Remote.Address), c.Remote.Port))
            .Distinct()
            .ToList();

        var unexpected = established
            .Where(r => !configured.Any(e => e.Protocol == TransportProtocol.Tcp && Normalize(e.Address).Equals(r.Address) && e.Port == r.Port))
            .ToList();
        if (unexpected.Count > 0)
            notes.Add($"Core is connected to {unexpected.Count} endpoint(s) not in its configuration; they will NOT be permitted.");

        var tcpConfigured = configured.Where(e => e.Protocol == TransportProtocol.Tcp).ToList();
        var tcpLive = tcpConfigured.Where(e => established.Any(r => r.Address.Equals(Normalize(e.Address)) && r.Port == e.Port)).ToList();

        List<ResolvedEndpoint> allowed;
        if (established.Count == 0 || tcpLive.Count == 0)
        {
            // Nothing observable yet (reconnecting, or UDP transport): fall back to configuration only.
            allowed = configured.ToList();
            if (tcpConfigured.Count > 0 && established.Count > 0)
                notes.Add("Live connections do not match any configured TCP endpoint; using configuration only.");
        }
        else
        {
            // Contradiction resolution: for TCP keep only configured endpoints that are live; keep UDP as configured.
            allowed = tcpLive.Concat(configured.Where(e => e.Protocol == TransportProtocol.Udp)).ToList();
            var dropped = tcpConfigured.Count - tcpLive.Count;
            if (dropped > 0) notes.Add($"{dropped} configured TCP endpoint(s) not in use were not permitted.");
        }

        return new Reconciliation(allowed.Distinct().ToList(), unexpected, notes);
    }

    private static IPAddress Normalize(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
}
