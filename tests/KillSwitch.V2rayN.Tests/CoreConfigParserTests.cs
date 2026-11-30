using KillSwitch.Core.Model;

namespace KillSwitch.V2rayN.Tests;

public class CoreConfigParserTests
{
    private static CoreConfig Parse(string json) => CoreConfigParser.Parse(json, "test.json")!;

    [Fact]
    public void Non_core_json_returns_null()
    {
        Assert.Null(CoreConfigParser.Parse("""{"foo":1}""", "x"));
        Assert.Null(CoreConfigParser.Parse("""[1,2]""", "x"));
    }

    [Fact]
    public void Xray_vless_ws_is_tcp_and_freedom_is_ignored()
    {
        var c = Parse("""
        { // comments are allowed in xray configs
          "outbounds": [
            { "tag": "proxy", "protocol": "vless",
              "settings": { "vnext": [ { "address": "203.0.113.10", "port": 443, "users": [] } ] },
              "streamSettings": { "network": "ws", "security": "tls" } },
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" },
          ]
        }
        """);
        Assert.Equal(CoreKind.Xray, c.Kind);
        var ep = Assert.Single(c.Endpoints);
        Assert.Equal(new ServerEndpoint("203.0.113.10", 443, TransportProtocol.Tcp, "proxy"), ep);
    }

    [Theory]
    [InlineData("kcp")]
    [InlineData("quic")]
    public void Xray_udp_transports(string network)
    {
        var c = Parse($$"""
        { "outbounds": [ { "tag": "p", "protocol": "vmess",
            "settings": { "vnext": [ { "address": "example.com", "port": "8443" } ] },
            "streamSettings": { "network": "{{network}}" } } ] }
        """);
        var ep = Assert.Single(c.Endpoints);
        Assert.Equal(TransportProtocol.Udp, ep.Protocol);
        Assert.Equal((ushort)8443, ep.Port);
        Assert.False(ep.IsIpLiteral);
    }

    [Fact]
    public void Xray_h3_alpn_is_udp()
    {
        var c = Parse("""
        { "outbounds": [ { "protocol": "vless", "settings": { "vnext": [ { "address": "198.51.100.7", "port": 443 } ] },
            "streamSettings": { "network": "xhttp", "tlsSettings": { "alpn": ["h3"] } } } ] }
        """);
        Assert.Equal(TransportProtocol.Udp, Assert.Single(c.Endpoints).Protocol);
    }

    [Fact]
    public void Xray_shadowsocks_needs_tcp_and_udp()
    {
        var c = Parse("""
        { "outbounds": [ { "tag": "ss", "protocol": "shadowsocks",
            "settings": { "servers": [ { "address": "198.51.100.1", "port": 8388 } ] } } ] }
        """);
        Assert.Equal([TransportProtocol.Tcp, TransportProtocol.Udp], c.Endpoints.Select(e => e.Protocol).Order());
    }

    [Fact]
    public void Xray_wireguard_peer_endpoint()
    {
        var c = Parse("""
        { "outbounds": [ { "tag": "wg", "protocol": "wireguard",
            "settings": { "peers": [ { "endpoint": "[2001:db8::5]:51820" } ] } } ] }
        """);
        var ep = Assert.Single(c.Endpoints);
        Assert.Equal("2001:db8::5", ep.Host);
        Assert.Equal(TransportProtocol.Udp, ep.Protocol);
    }

    [Fact]
    public void Xray_chained_outbound_is_skipped_with_warning()
    {
        var c = Parse("""
        { "outbounds": [
            { "tag": "front", "protocol": "trojan", "settings": { "servers": [ { "address": "203.0.113.1", "port": 443 } ] } },
            { "tag": "back", "protocol": "vless", "settings": { "vnext": [ { "address": "203.0.113.2", "port": 443 } ] },
              "streamSettings": { "sockopt": { "dialerProxy": "front" } } } ] }
        """);
        Assert.Equal("203.0.113.1", Assert.Single(c.Endpoints).Host);
        Assert.Contains(c.Warnings, w => w.Contains("back"));
    }

    [Fact]
    public void Unknown_protocol_and_bad_port_create_no_endpoint()
    {
        var c = Parse("""
        { "outbounds": [
            { "tag": "x", "protocol": "mystery", "settings": { "address": "203.0.113.1", "port": 1 } },
            { "tag": "y", "protocol": "vmess", "settings": { "vnext": [ { "address": "203.0.113.2", "port": 0 } ] } },
            { "tag": "z", "protocol": "vmess", "settings": { "vnext": [ { "address": "203.0.113.3", "port": 70000 } ] } } ] }
        """);
        Assert.Empty(c.Endpoints);
        Assert.Equal(3, c.Warnings.Count);
    }

    [Fact]
    public void Loopback_hosts_are_local_chaining_not_endpoints()
    {
        var c = Parse("""
        { "outbounds": [ { "type": "socks", "tag": "to-xray", "server": "127.0.0.1", "server_port": 10808 } ],
          "inbounds": [ { "type": "tun", "interface_name": "singbox_tun", "address": ["172.18.0.1/30"] } ] }
        """);
        Assert.Equal(CoreKind.SingBox, c.Kind);
        Assert.Empty(c.Endpoints);
        Assert.Equal(["singbox_tun"], c.TunInterfaceNames);
    }

    [Fact]
    public void SingBox_protocols_and_transports()
    {
        var c = Parse("""
        { "outbounds": [
            { "type": "vless", "tag": "v", "server": "203.0.113.1", "server_port": 443 },
            { "type": "hysteria2", "tag": "h", "server": "203.0.113.2", "server_port": 8443 },
            { "type": "tuic", "tag": "t", "server": "203.0.113.3", "server_port": 9443 },
            { "type": "shadowsocks", "tag": "s", "server": "203.0.113.4", "server_port": 8388, "network": "tcp" },
            { "type": "selector", "tag": "sel", "outbounds": ["v","h"] },
            { "type": "direct", "tag": "direct" } ] }
        """);
        Assert.Contains(new ServerEndpoint("203.0.113.1", 443, TransportProtocol.Tcp, "v"), c.Endpoints);
        Assert.Contains(new ServerEndpoint("203.0.113.2", 8443, TransportProtocol.Udp, "h"), c.Endpoints);
        Assert.Contains(new ServerEndpoint("203.0.113.3", 9443, TransportProtocol.Udp, "t"), c.Endpoints);
        Assert.Contains(new ServerEndpoint("203.0.113.4", 8388, TransportProtocol.Tcp, "s"), c.Endpoints);
        Assert.Equal(4, c.Endpoints.Count);
    }

    [Fact]
    public void SingBox_port_hopping_and_detour_are_refused()
    {
        var c = Parse("""
        { "outbounds": [
            { "type": "hysteria2", "tag": "hop", "server": "203.0.113.2", "server_ports": ["20000:30000"] },
            { "type": "vless", "tag": "chained", "server": "203.0.113.5", "server_port": 443, "detour": "hop" } ] }
        """);
        Assert.Empty(c.Endpoints);
        Assert.Equal(2, c.Warnings.Count);
    }

    [Fact]
    public void SingBox_wireguard_endpoint_section()
    {
        var c = Parse("""
        { "outbounds": [ { "type": "direct" } ],
          "endpoints": [ { "type": "wireguard", "tag": "wg", "peers": [ { "address": "198.51.100.9", "port": 51820 } ] } ] }
        """);
        Assert.Equal(new ServerEndpoint("198.51.100.9", 51820, TransportProtocol.Udp, "wg"), Assert.Single(c.Endpoints));
    }

    [Theory]
    [InlineData("example.com:443", "example.com", 443)]
    [InlineData("[2001:db8::1]:8443", "2001:db8::1", 8443)]
    [InlineData("1.2.3.4:51820", "1.2.3.4", 51820)]
    public void Split_host_port(string input, string host, int port)
    {
        Assert.True(CoreConfigParser.TrySplitHostPort(input, out var h, out var p));
        Assert.Equal(host, h);
        Assert.Equal(port, p);
    }

    [Theory]
    [InlineData("noport")]
    [InlineData("host:")]
    [InlineData("host:0")]
    [InlineData("host:99999")]
    public void Split_host_port_rejects(string input) => Assert.False(CoreConfigParser.TrySplitHostPort(input, out _, out _));
}
