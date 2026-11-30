using System.Net;
using System.Text.Json;
using KillSwitch.Core.Model;

namespace KillSwitch.Engine.Dns;

public sealed record ResolutionResult(IReadOnlyList<ResolvedEndpoint> Resolved, IReadOnlyList<string> Warnings);

public interface IEndpointResolver
{
    /// <param name="bindAddress">Local physical address to send DoH from, so it matches the bootstrap permit even while a TUN route exists.</param>
    Task<ResolutionResult> ResolveAsync(IReadOnlyList<ServerEndpoint> endpoints, IPAddress? bindAddress, CancellationToken ct);
}

/// <summary>
/// Turns configured server hosts into IPs without opening plaintext DNS:
/// IP literals pass through; domains use the DoH bootstrap resolver, with a persisted cache so that
/// permits can be rebuilt after a reboot even before DNS is reachable. Stale entries are used only
/// when refresh fails (they are the server's own addresses, never a wider permission).
/// </summary>
public sealed class EndpointResolver(IDohClient doh, string? cacheFile, TimeProvider? time = null) : IEndpointResolver
{
    private static readonly TimeSpan MinTtl = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan MaxTtl = TimeSpan.FromDays(1);
    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly Dictionary<string, CacheEntry> _cache = Load(cacheFile);
    private readonly SemaphoreSlim _gate = new(1, 1);

    internal sealed record CacheEntry(List<string> Addresses, DateTimeOffset ExpiresUtc);

    public async Task<ResolutionResult> ResolveAsync(IReadOnlyList<ServerEndpoint> endpoints, IPAddress? bindAddress, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var resolved = new List<ResolvedEndpoint>();
            var warnings = new List<string>();
            foreach (var group in endpoints.GroupBy(e => e.Host.Trim('[', ']'), StringComparer.OrdinalIgnoreCase))
            {
                var ips = await AddressesFor(group.Key, bindAddress, warnings, ct);
                foreach (var ep in group)
                foreach (var ip in ips)
                    resolved.Add(new ResolvedEndpoint(ip, ep.Port, ep.Protocol));
            }
            return new ResolutionResult(resolved.Distinct().ToList(), warnings);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<IReadOnlyList<IPAddress>> AddressesFor(string host, IPAddress? bindAddress, List<string> warnings, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out var literal)) return [literal];

        var now = _time.GetUtcNow();
        var key = host.ToLowerInvariant().TrimEnd('.');
        if (_cache.TryGetValue(key, out var hit) && hit.ExpiresUtc > now)
            return hit.Addresses.Select(IPAddress.Parse).ToList();

        try
        {
            var answers = await doh.ResolveAsync(key, bindAddress, ct);
            if (answers.Count > 0)
            {
                var ttl = TimeSpan.FromTicks(Math.Clamp(answers.Min(a => a.Ttl).Ticks, MinTtl.Ticks, MaxTtl.Ticks));
                _cache[key] = new CacheEntry(answers.Select(a => a.Address.ToString()).Distinct().ToList(), now + ttl);
                Save();
                return answers.Select(a => a.Address).Distinct().ToList();
            }
            warnings.Add($"DoH returned no addresses for {key}.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            warnings.Add($"DoH lookup for {key} failed: {Describe(ex)}");
        }

        if (hit is not null)
        {
            warnings.Add($"Using cached (stale) addresses for {key}.");
            return hit.Addresses.Select(IPAddress.Parse).ToList();
        }
        warnings.Add($"No address for {key}; the core cannot reach this server until resolution succeeds.");
        return [];
    }

    private static string Describe(Exception ex)
    {
        var parts = new List<string>();
        for (var e = ex; e is not null; e = e.InnerException)
            parts.Add(string.IsNullOrWhiteSpace(e.Message) ? e.GetType().Name : $"{e.GetType().Name}: {e.Message}");
        return string.Join(" <- ", parts);
    }

    private static Dictionary<string, CacheEntry> Load(string? file)
    {
        try
        {
            if (file is not null && File.Exists(file))
                return JsonSerializer.Deserialize<Dictionary<string, CacheEntry>>(File.ReadAllText(file)) ?? new();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { }
        return new();
    }

    private void Save()
    {
        if (cacheFile is null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(cacheFile)!);
            var tmp = cacheFile + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(_cache));
            File.Move(tmp, cacheFile, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
