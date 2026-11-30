using System.Globalization;
using System.Net;
using System.Text.Json;
using KillSwitch.Core.Model;

namespace KillSwitch.V2rayN;

/// <summary>
/// Extracts remote server endpoints and TUN names from Xray or sing-box JSON.
/// Conservative: anything it cannot interpret precisely is reported as a warning and NOT
/// turned into an endpoint (a missing permit fails closed; a wrong permit would widen access).
/// </summary>
public static class CoreConfigParser
{
    private static readonly JsonDocumentOptions Options = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        MaxDepth = 128,
    };

    private static readonly HashSet<string> XrayLocalProtocols = new(StringComparer.OrdinalIgnoreCase)
        { "freedom", "blackhole", "dns", "loopback" };

    private static readonly HashSet<string> SingBoxLocalTypes = new(StringComparer.OrdinalIgnoreCase)
        { "direct", "block", "dns", "selector", "urltest" };

    /// <returns>null when the JSON is not a core configuration.</returns>
    public static CoreConfig? Parse(string json, string sourcePath)
    {
        using var doc = JsonDocument.Parse(json, Options);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) return null;

        var kind = DetectKind(root);
        if (kind is null) return null;

        var endpoints = new List<ServerEndpoint>();
        var tuns = new List<string>();
        var warnings = new List<string>();

        if (kind == CoreKind.Xray) ParseXray(root, endpoints, tuns, warnings);
        else ParseSingBox(root, endpoints, tuns, warnings);
        ParseDnsServers(root, endpoints);

        return new CoreConfig(kind.Value, sourcePath, endpoints.Distinct().ToList(), tuns.Distinct().ToList(), warnings);
    }

    internal static CoreKind? DetectKind(JsonElement root)
    {
        if (!root.TryGetProperty("outbounds", out var obs) || obs.ValueKind != JsonValueKind.Array) return null;
        foreach (var ob in obs.EnumerateArray())
        {
            if (ob.ValueKind != JsonValueKind.Object) continue;
            if (ob.TryGetProperty("protocol", out _)) return CoreKind.Xray;
            if (ob.TryGetProperty("type", out _)) return CoreKind.SingBox;
        }
        return null;
    }

    // ---------------------------------------------------------------- Xray

    private static void ParseXray(JsonElement root, List<ServerEndpoint> eps, List<string> tuns, List<string> warn)
    {
        var i = 0;
        foreach (var ob in root.GetProperty("outbounds").EnumerateArray())
        {
            var tag = Str(ob, "tag") ?? $"outbound#{i}";
            i++;
            var protocol = Str(ob, "protocol");
            if (protocol is null || XrayLocalProtocols.Contains(protocol)) continue;

            var stream = Obj(ob, "streamSettings");
            if (Str(Obj(ob, "proxySettings"), "tag") is not null || Str(Obj(stream, "sockopt"), "dialerProxy") is not null)
            {
                warn.Add($"[{tag}] chained through another outbound; only the first hop needs a direct permit.");
                continue;
            }

            var transports = XrayTransports(protocol, stream);
            var settings = Obj(ob, "settings");
            var hosts = new List<(string Host, ushort Port)>();

            switch (protocol.ToLowerInvariant())
            {
                case "vmess":
                case "vless":
                    AddServers(Arr(settings, "vnext"), hosts, tag, warn);
                    AddDirect(settings, hosts, tag, warn);
                    break;
                case "trojan":
                case "shadowsocks":
                case "socks":
                case "http":
                    AddServers(Arr(settings, "servers"), hosts, tag, warn);
                    AddDirect(settings, hosts, tag, warn);
                    break;
                case "wireguard":
                    foreach (var peer in Arr(settings, "peers"))
                    {
                        var endpoint = Str(peer, "endpoint");
                        if (endpoint is not null && TrySplitHostPort(endpoint, out var h, out var p)) hosts.Add((h, p));
                        else warn.Add($"[{tag}] wireguard peer without parsable endpoint.");
                    }
                    break;
                case "hysteria":
                    AddDirect(settings, hosts, tag, warn);
                    break;
                default:
                    warn.Add($"[{tag}] unsupported outbound protocol '{protocol}'; no permit created.");
                    break;
            }

            Emit(hosts, transports, tag, eps);
        }

        foreach (var ib in Arr(root, "inbounds"))
        {
            if (string.Equals(Str(ib, "protocol"), "tun", StringComparison.OrdinalIgnoreCase))
                tuns.Add(Str(Obj(ib, "settings"), "name") ?? "xray0");
        }
    }

    private static TransportProtocol[] XrayTransports(string protocol, JsonElement? stream)
    {
        switch (protocol.ToLowerInvariant())
        {
            case "wireguard":
            case "hysteria":
                return [TransportProtocol.Udp];
        }

        var network = (Str(stream, "network") ?? "tcp").ToLowerInvariant();
        var isUdpTransport = network is "kcp" or "mkcp" or "quic" || AlpnHasH3(stream);
        if (isUdpTransport) return [TransportProtocol.Udp];

        // Shadowsocks relays UDP to the same server port over UDP.
        return protocol.Equals("shadowsocks", StringComparison.OrdinalIgnoreCase)
            ? [TransportProtocol.Tcp, TransportProtocol.Udp]
            : [TransportProtocol.Tcp];
    }

    private static bool AlpnHasH3(JsonElement? stream)
    {
        foreach (var name in new[] { "tlsSettings", "realitySettings" })
        {
            if (Prop(Obj(stream, name), "alpn") is not { ValueKind: JsonValueKind.Array } alpn) continue;
            foreach (var a in alpn.EnumerateArray())
                if (a.ValueKind == JsonValueKind.String && a.GetString()!.StartsWith("h3", StringComparison.OrdinalIgnoreCase))
                    return true;
        }
        return false;
    }

    private static void AddServers(IEnumerable<JsonElement> servers, List<(string, ushort)> hosts, string tag, List<string> warn)
    {
        foreach (var s in servers) AddDirect(s, hosts, tag, warn, required: true);
    }

    private static void AddDirect(JsonElement? obj, List<(string, ushort)> hosts, string tag, List<string> warn, bool required = false)
    {
        var host = Str(obj, "address") ?? Str(obj, "server");
        var portEl = Prop(obj, "port") ?? Prop(obj, "server_port");
        if (host is null && portEl is null)
        {
            if (required) warn.Add($"[{tag}] server entry without address/port.");
            return;
        }
        if (host is null || !TryPort(portEl, out var port))
        {
            warn.Add($"[{tag}] invalid address/port; no permit created.");
            return;
        }
        hosts.Add((host, port));
    }

    // ---------------------------------------------------------------- sing-box

    private static void ParseSingBox(JsonElement root, List<ServerEndpoint> eps, List<string> tuns, List<string> warn)
    {
        var i = 0;
        foreach (var ob in root.GetProperty("outbounds").EnumerateArray())
        {
            var tag = Str(ob, "tag") ?? $"outbound#{i}";
            i++;
            var type = Str(ob, "type");
            if (type is null || SingBoxLocalTypes.Contains(type)) continue;

            if (Str(ob, "detour") is not null)
            {
                warn.Add($"[{tag}] uses detour; only the first hop needs a direct permit.");
                continue;
            }

            if (Prop(ob, "server_ports") is not null)
            {
                warn.Add($"[{tag}] uses port hopping (server_ports); not supported, no permit created.");
                continue;
            }

            var hosts = new List<(string, ushort)>();
            TransportProtocol[] transports;
            switch (type.ToLowerInvariant())
            {
                case "hysteria":
                case "hysteria2":
                case "tuic":
                    transports = [TransportProtocol.Udp];
                    AddDirect(ob, hosts, tag, warn, required: true);
                    break;
                case "wireguard":
                    transports = [TransportProtocol.Udp];
                    AddDirect(ob, hosts, tag, warn);
                    AddSingBoxPeers(ob, hosts, tag, warn);
                    break;
                case "shadowsocks":
                    transports = (Str(ob, "network") ?? "").ToLowerInvariant() switch
                    {
                        "tcp" => [TransportProtocol.Tcp],
                        "udp" => [TransportProtocol.Udp],
                        _ => [TransportProtocol.Tcp, TransportProtocol.Udp],
                    };
                    AddDirect(ob, hosts, tag, warn, required: true);
                    break;
                case "vmess":
                case "vless":
                case "trojan":
                case "socks":
                case "http":
                case "shadowtls":
                case "anytls":
                case "ssh":
                    transports = Str(Obj(ob, "transport"), "type") is "quic" ? [TransportProtocol.Udp] : [TransportProtocol.Tcp];
                    AddDirect(ob, hosts, tag, warn, required: true);
                    break;
                default:
                    warn.Add($"[{tag}] unsupported outbound type '{type}'; no permit created.");
                    continue;
            }
            Emit(hosts, transports, tag, eps);
        }

        foreach (var ep in Arr(root, "endpoints"))
        {
            if (!string.Equals(Str(ep, "type"), "wireguard", StringComparison.OrdinalIgnoreCase)) continue;
            var tag = Str(ep, "tag") ?? "wireguard-endpoint";
            if (Str(ep, "detour") is not null) { warn.Add($"[{tag}] uses detour; skipped."); continue; }
            var hosts = new List<(string, ushort)>();
            AddSingBoxPeers(ep, hosts, tag, warn);
            Emit(hosts, [TransportProtocol.Udp], tag, eps);
        }

        foreach (var ib in Arr(root, "inbounds"))
        {
            if (string.Equals(Str(ib, "type"), "tun", StringComparison.OrdinalIgnoreCase))
                tuns.Add(Str(ib, "interface_name") ?? "tun0");
        }
    }

    private static void AddSingBoxPeers(JsonElement ob, List<(string, ushort)> hosts, string tag, List<string> warn)
    {
        foreach (var peer in Arr(ob, "peers"))
        {
            var host = Str(peer, "address") ?? Str(peer, "server");
            var portEl = Prop(peer, "port") ?? Prop(peer, "server_port");
            if (host is not null && TryPort(portEl, out var port)) hosts.Add((host, port));
            else warn.Add($"[{tag}] wireguard peer without address/port.");
        }
    }

    // ---------------------------------------------------------------- DNS

    /// <summary>
    /// The core resolves its own server domain (and direct-routed domains) through the DNS servers in
    /// its config. Without a permit for them the core cannot reconnect once its DNS cache expires.
    /// Only explicit remote servers are permitted, for the core process, at their exact port.
    /// </summary>
    private static void ParseDnsServers(JsonElement root, List<ServerEndpoint> eps)
    {
        if (Obj(root, "dns") is not { } dns || Prop(dns, "servers") is not { ValueKind: JsonValueKind.Array } servers) return;
        foreach (var s in servers.EnumerateArray())
        {
            string? addr = s.ValueKind == JsonValueKind.String ? s.GetString()
                : Str(s, "address") ?? Str(s, "server");
            ushort? explicitPort = null;
            if (s.ValueKind == JsonValueKind.Object && TryPort(Prop(s, "port") ?? Prop(s, "server_port"), out var pp)) explicitPort = pp;
            string? type = s.ValueKind == JsonValueKind.Object ? Str(s, "type") : null;
            if (string.IsNullOrWhiteSpace(addr)) continue;
            if (TryDnsEndpoint(addr!, type, explicitPort, out var host, out var port, out var proto) && !IsLocalHost(host))
                eps.Add(new ServerEndpoint(host, port, proto, "dns"));
        }
    }

    internal static bool TryDnsEndpoint(string addr, string? type, ushort? explicitPort,
        out string host, out ushort port, out TransportProtocol proto)
    {
        host = ""; port = 0; proto = TransportProtocol.Udp;
        var a = addr.Trim();
        var scheme = type?.ToLowerInvariant();
        var sep = a.IndexOf("://", StringComparison.Ordinal);
        if (sep > 0) { scheme = a[..sep].ToLowerInvariant(); a = a[(sep + 3)..]; }
        scheme = scheme?.Replace("+local", "");
        ushort defPort;
        switch (scheme)
        {
            case null or "" or "udp": proto = TransportProtocol.Udp; defPort = 53; break;
            case "tcp": proto = TransportProtocol.Tcp; defPort = 53; break;
            case "https" or "h2": proto = TransportProtocol.Tcp; defPort = 443; break;
            case "tls": proto = TransportProtocol.Tcp; defPort = 853; break;
            case "quic": proto = TransportProtocol.Udp; defPort = 853; break;
            case "h3": proto = TransportProtocol.Udp; defPort = 443; break;
            default: return false; // fakedns, dhcp, local, rcode, ...
        }
        var slash = a.IndexOf('/');
        if (slash >= 0) a = a[..slash];
        // Bare keywords ("fakedns", "local", "localhost") are not remote servers.
        if (a.Length == 0 || (!a.Contains('.') && !a.Contains(':'))) return false;
        if (a.StartsWith('[') || a.Count(c => c == ':') == 1)
        {
            if (TrySplitHostPort(a, out var h, out var p)) { host = h; port = p; return true; }
            if (!a.StartsWith('[')) return false;
            host = a.Trim('[', ']');
        }
        else host = a;
        port = explicitPort ?? defPort;
        return host.Length > 0;
    }

    // ---------------------------------------------------------------- helpers

    private static void Emit(List<(string Host, ushort Port)> hosts, TransportProtocol[] transports, string tag, List<ServerEndpoint> eps)
    {
        foreach (var (host, port) in hosts)
        {
            if (IsLocalHost(host)) continue; // local chaining between cores (e.g. sing-box TUN -> xray socks)
            foreach (var t in transports)
                eps.Add(new ServerEndpoint(host, port, t, tag));
        }
    }

    internal static bool IsLocalHost(string host)
    {
        var h = host.Trim('[', ']');
        if (h.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return true;
        return IPAddress.TryParse(h, out var ip) && (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any));
    }

    internal static bool TrySplitHostPort(string s, out string host, out ushort port)
    {
        host = "";
        port = 0;
        var idx = s.LastIndexOf(':');
        if (idx <= 0 || idx == s.Length - 1) return false;
        host = s[..idx].Trim('[', ']');
        return ushort.TryParse(s[(idx + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) && port != 0;
    }

    private static bool TryPort(JsonElement? el, out ushort port)
    {
        port = 0;
        if (el is not { } e) return false;
        if (e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out var n) && n is > 0 and <= 65535)
        {
            port = (ushort)n;
            return true;
        }
        return e.ValueKind == JsonValueKind.String &&
               ushort.TryParse(e.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out port) && port != 0;
    }

    private static JsonElement? Prop(JsonElement? obj, string name) =>
        obj is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty(name, out var v) && v.ValueKind != JsonValueKind.Null ? v : null;

    private static JsonElement? Obj(JsonElement? obj, string name) =>
        Prop(obj, name) is { ValueKind: JsonValueKind.Object } v ? v : null;

    private static IEnumerable<JsonElement> Arr(JsonElement? obj, string name) =>
        Prop(obj, name) is { ValueKind: JsonValueKind.Array } v
            ? v.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object)
            : [];

    private static string? Str(JsonElement? obj, string name) =>
        Prop(obj, name) is { ValueKind: JsonValueKind.String } v && !string.IsNullOrWhiteSpace(v.GetString()) ? v.GetString() : null;
}
