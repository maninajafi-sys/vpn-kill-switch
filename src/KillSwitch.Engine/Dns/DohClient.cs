using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace KillSwitch.Engine.Dns;

public sealed record DnsAnswer(IPAddress Address, TimeSpan Ttl);

public interface IDohClient
{
    IPAddress ResolverAddress { get; }
    /// <param name="bindAddress">Optional local address to send from (e.g. the TUN adapter).</param>
    Task<IReadOnlyList<DnsAnswer>> ResolveAsync(string host, IPAddress? bindAddress, CancellationToken ct);
}

/// <summary>
/// Minimal DNS-over-HTTPS (JSON API) client. The resolver URL must use an IP literal, so no plaintext DNS is
/// ever needed; certificate validation stays on (Cloudflare/Google certificates include their IP addresses).
/// </summary>
public sealed partial class DohClient : IDohClient
{
    private readonly Uri _baseUri;
    private readonly TimeSpan _timeout;

    public DohClient(string url, TimeSpan? timeout = null)
    {
        _baseUri = new Uri(url, UriKind.Absolute);
        if (_baseUri.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("DoH URL must be https.", nameof(url));
        if (!IPAddress.TryParse(_baseUri.Host.Trim('[', ']'), out var ip))
            throw new ArgumentException("DoH URL host must be an IP literal.", nameof(url));
        ResolverAddress = ip;
        _timeout = timeout ?? TimeSpan.FromSeconds(5);
    }

    public IPAddress ResolverAddress { get; }
    public ushort Port => (ushort)_baseUri.Port;

    public async Task<IReadOnlyList<DnsAnswer>> ResolveAsync(string host, IPAddress? bindAddress, CancellationToken ct)
    {
        if (!IsValidHostName(host))
            throw new ArgumentException($"Invalid host name '{host}'.", nameof(host));

        var types = bindAddress?.AddressFamily switch
        {
            AddressFamily.InterNetwork => new[] { "A" },
            AddressFamily.InterNetworkV6 => new[] { "AAAA" },
            _ => new[] { "A", "AAAA" },
        };

        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectCallback = async (ctx, token) =>
            {
                var socket = new Socket(ResolverAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    if (bindAddress is not null) socket.Bind(new IPEndPoint(bindAddress, 0));
                    await socket.ConnectAsync(new IPEndPoint(ResolverAddress, ctx.DnsEndPoint.Port), token);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };
        using var client = new HttpClient(handler) { Timeout = _timeout };

        var answers = new List<DnsAnswer>();
        foreach (var type in types)
        {
            var uri = new UriBuilder(_baseUri) { Query = $"name={Uri.EscapeDataString(host)}&type={type}" }.Uri;
            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            req.Headers.Accept.ParseAdd("application/dns-json");
            using var resp = await client.SendAsync(req, ct);
            resp.EnsureSuccessStatusCode();
            answers.AddRange(Parse(await resp.Content.ReadAsStringAsync(ct)));
        }
        return answers;
    }

    internal static IReadOnlyList<DnsAnswer> Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (!root.TryGetProperty("Status", out var status) || status.GetInt32() != 0)
            return [];
        if (!root.TryGetProperty("Answer", out var answer) || answer.ValueKind != JsonValueKind.Array)
            return [];

        var list = new List<DnsAnswer>();
        foreach (var a in answer.EnumerateArray())
        {
            var type = a.TryGetProperty("type", out var t) ? t.GetInt32() : 0;
            if (type is not (1 or 28)) continue; // A / AAAA only (CNAMEs are followed by the resolver)
            if (!a.TryGetProperty("data", out var data) || !IPAddress.TryParse(data.GetString(), out var ip)) continue;
            if ((type == 1) != (ip.AddressFamily == AddressFamily.InterNetwork)) continue;
            var ttl = a.TryGetProperty("TTL", out var ttlEl) && ttlEl.TryGetInt32(out var s) ? s : 60;
            list.Add(new DnsAnswer(ip, TimeSpan.FromSeconds(Math.Max(0, ttl))));
        }
        return list;
    }

    internal static bool IsValidHostName(string host) =>
        host.Length is > 0 and <= 253 && HostRegex().IsMatch(host);

    [GeneratedRegex(@"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$")]
    private static partial Regex HostRegex();
}
