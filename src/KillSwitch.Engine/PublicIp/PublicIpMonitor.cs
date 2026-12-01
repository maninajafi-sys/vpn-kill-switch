using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace KillSwitch.Engine.PublicIp;

public sealed record IpObservation(DateTimeOffset TimeUtc, IPAddress Address, string? Country, string? City, string? TimeZone, string? Org);

public interface IPublicIpSource
{
    Task<IpObservation?> GetAsync(CancellationToken ct);
}

/// <summary>
/// Looks up the public IP through the normal route (i.e. through the tunnel when protected).
/// ipwho.is gives location and time zone; ipify is a plain fallback.
/// </summary>
public sealed class HttpPublicIpSource(TimeProvider? time = null) : IPublicIpSource
{
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    public async Task<IpObservation?> GetAsync(CancellationToken ct)
    {
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false, PooledConnectionLifetime = TimeSpan.Zero })
        {
            Timeout = TimeSpan.FromSeconds(8),
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0");
        try
        {
            var json = await client.GetStringAsync("https://ipwho.is/", ct);
            if (Parse(json, _time.GetUtcNow()) is { } obs) return obs;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException) { }

        // Second geo source: without a location the time zone cannot be checked or aligned.
        try
        {
            var json = await client.GetStringAsync("https://ipapi.co/json/", ct);
            if (ParseIpApi(json, _time.GetUtcNow()) is { } obs) return obs;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException) { }

        try
        {
            var text = (await client.GetStringAsync("https://api.ipify.org", ct)).Trim();
            return IPAddress.TryParse(text, out var ip) ? new IpObservation(_time.GetUtcNow(), ip, null, null, null, null) : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return null;
        }
    }

    internal static IpObservation? Parse(string json, DateTimeOffset now)
    {
        using var doc = JsonDocument.Parse(json);
        var r = doc.RootElement;
        if (r.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.False) return null;
        if (!r.TryGetProperty("ip", out var ipEl) || !IPAddress.TryParse(ipEl.GetString(), out var ip)) return null;
        static string? S(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        var tz = r.TryGetProperty("timezone", out var t) && t.ValueKind == JsonValueKind.Object ? S(t, "id") : null;
        var org = r.TryGetProperty("connection", out var c) && c.ValueKind == JsonValueKind.Object ? S(c, "org") ?? S(c, "isp") : null;
        return new IpObservation(now, ip, S(r, "country"), S(r, "city"), tz, org);
    }

    /// <summary>ipapi.co format: flat object with country_name, city, timezone, org; "error": true on failure.</summary>
    internal static IpObservation? ParseIpApi(string json, DateTimeOffset now)
    {
        using var doc = JsonDocument.Parse(json);
        var r = doc.RootElement;
        if (r.TryGetProperty("error", out var err) && err.ValueKind == JsonValueKind.True) return null;
        if (!r.TryGetProperty("ip", out var ipEl) || !IPAddress.TryParse(ipEl.GetString(), out var ip)) return null;
        static string? S(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        return new IpObservation(now, ip, S(r, "country_name"), S(r, "city"), S(r, "timezone"), S(r, "org"));
    }
}

/// <summary>Tracks the public IP over time and counts changes since the service started.</summary>
public sealed class PublicIpMonitor(int warningThreshold = 3, int historyCapacity = 200)
{
    private readonly object _gate = new();
    private readonly List<IpObservation> _history = new();

    public DateTimeOffset StartedUtc { get; } = DateTimeOffset.UtcNow;
    public int Changes { get; private set; }
    public IpObservation? Current { get; private set; }
    public int WarningThreshold { get; set; } = warningThreshold;

    /// <returns>The previous observation when the IP changed; otherwise null.</returns>
    public IpObservation? Record(IpObservation obs)
    {
        lock (_gate)
        {
            var previous = Current;
            Current = obs;
            if (previous is not null && previous.Address.Equals(obs.Address))
            {
                return null;
            }
            _history.Add(obs);
            if (_history.Count > historyCapacity) _history.RemoveAt(0);
            if (previous is null) return null;
            Changes++;
            return previous;
        }
    }

    public IReadOnlyList<IpObservation> History
    {
        get { lock (_gate) return _history.ToList(); }
    }

    public string? Warning => Changes >= WarningThreshold
        ? $"Your public IP changed {Changes} times since monitoring started. Frequent changes are a strong VPN signal for websites; consider a VPN plan with a static (dedicated) IP."
        : null;

    /// <summary>True/false when both time zones are known; null otherwise.</summary>
    public static bool? TimeZoneMatches(string? ianaZone, TimeZoneInfo local)
    {
        if (string.IsNullOrEmpty(ianaZone)) return null;
        if (!TimeZoneInfo.TryConvertIanaIdToWindowsId(ianaZone, out var windowsId)) return null;
        if (string.Equals(windowsId, local.Id, StringComparison.OrdinalIgnoreCase)) return true;
        try
        {
            // Different ids can still mean the same offsets today (e.g. two zones in one country).
            var other = TimeZoneInfo.FindSystemTimeZoneById(windowsId);
            var now = DateTimeOffset.UtcNow;
            return other.GetUtcOffset(now) == local.GetUtcOffset(now);
        }
        catch (TimeZoneNotFoundException)
        {
            return null;
        }
    }
}
