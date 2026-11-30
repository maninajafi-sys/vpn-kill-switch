using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;

namespace KillSwitch.Network;

public sealed record ProbeOptions
{
    /// <summary>Plain-HTTP endpoints that answer 204. Plain HTTP avoids TLS interception false positives on status.</summary>
    public IReadOnlyList<Uri> Targets { get; init; } =
    [
        new("http://cp.cloudflare.com/generate_204"),
        new("http://www.gstatic.com/generate_204"),
        new("http://connectivitycheck.gstatic.com/generate_204"),
    ];

    public int RequiredSuccesses { get; init; } = 2;
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(8);
}

public sealed record ProbeAttempt(Uri Target, bool Success, IPEndPoint? LocalEndPoint, string Detail);

public sealed record ProbeResult(IReadOnlyList<ProbeAttempt> Attempts, int RequiredSuccesses)
{
    public int Successes => Attempts.Count(a => a.Success);
    public bool Passed => Successes >= RequiredSuccesses;
}

public interface ITunnelProber
{
    Task<ProbeResult> ProbeAsync(IPAddress tunLocalAddress, CancellationToken ct);
}

/// <summary>
/// Requirement 8: proves that real traffic flows THROUGH the TUN adapter.
/// <list type="bullet">
/// <item>The socket is bound to the TUN adapter's own address (strong host model ⇒ egress via TUN).</item>
/// <item>After connect, the local endpoint is checked to still be the TUN address.</item>
/// <item>System/WinINET proxy is ignored, so a local socks/http inbound cannot produce a false positive.</item>
/// <item>A nonce defeats caches; only an exact HTTP 204 counts.</item>
/// </list>
/// </summary>
/// <summary>Resolves a host name, sending any DNS traffic from <c>bindAddress</c> (i.e. through the TUN adapter).</summary>
public delegate Task<IPAddress[]> ProbeHostResolver(string host, IPAddress bindAddress, CancellationToken ct);

public sealed class TunnelProber(ProbeOptions options, ILogger<TunnelProber> logger, ProbeHostResolver? resolver = null) : ITunnelProber
{
    // Default: system resolver. The service injects DoH-over-TUN, because while the tunnel is not yet trusted
    // only the service process may use TUN (the Windows DNS client runs in svchost and would be blocked).
    private readonly ProbeHostResolver _resolve = resolver ??
        ((host, bind, ct) => Dns.GetHostAddressesAsync(host, bind.AddressFamily, ct));

    public async Task<ProbeResult> ProbeAsync(IPAddress tunLocalAddress, CancellationToken ct)
    {
        var attempts = await Task.WhenAll(options.Targets.Select(t => ProbeOneAsync(t, tunLocalAddress, ct)));
        var result = new ProbeResult(attempts, options.RequiredSuccesses);
        logger.LogInformation("Tunnel probe via {Local}: {Ok}/{Total} (need {Need}).",
            tunLocalAddress, result.Successes, attempts.Length, options.RequiredSuccesses);
        return result;
    }

    private async Task<ProbeAttempt> ProbeOneAsync(Uri target, IPAddress bindAddress, CancellationToken ct)
    {
        IPEndPoint? observedLocal = null;
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectCallback = async (ctx, token) =>
            {
                var addresses = (await _resolve(ctx.DnsEndPoint.Host, bindAddress, token))
                    .Where(a => a.AddressFamily == bindAddress.AddressFamily).ToArray();
                if (addresses.Length == 0)
                    throw new SocketException((int)SocketError.HostNotFound);

                var socket = new Socket(bindAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    socket.Bind(new IPEndPoint(bindAddress, 0));
                    await socket.ConnectAsync(new IPEndPoint(addresses[0], ctx.DnsEndPoint.Port), token);
                    observedLocal = socket.LocalEndPoint as IPEndPoint;
                    if (observedLocal is null || !observedLocal.Address.Equals(bindAddress))
                        throw new InvalidOperationException($"Socket left via {observedLocal}, not the TUN address.");
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };

        using var client = new HttpClient(handler) { Timeout = options.Timeout };
        var nonce = Convert.ToHexString(Guid.NewGuid().ToByteArray());
        var uri = new UriBuilder(target) { Query = "ks=" + nonce }.Uri;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            req.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoCache = true, NoStore = true };
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            var ok = resp.StatusCode == HttpStatusCode.NoContent;
            return new ProbeAttempt(target, ok, observedLocal, $"HTTP {(int)resp.StatusCode}");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or SocketException or InvalidOperationException)
        {
            return new ProbeAttempt(target, false, observedLocal, ex.GetType().Name + ": " + ex.Message);
        }
    }
}
