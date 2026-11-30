using KillSwitch.Core.Model;
using KillSwitch.V2rayN;

namespace KillSwitch.V2rayN.Tests;

/// <summary>The core must reach its own DNS servers or it cannot re-resolve its server domain after the cache expires.</summary>
public class DnsServerParsingTests
{
    [Theory]
    [InlineData("https://cloudflare-dns.com/dns-query", "cloudflare-dns.com", 443, TransportProtocol.Tcp)]
    [InlineData("https+local://1.1.1.1/dns-query", "1.1.1.1", 443, TransportProtocol.Tcp)]
    [InlineData("8.8.8.8", "8.8.8.8", 53, TransportProtocol.Udp)]
    [InlineData("tcp://9.9.9.9:5353", "9.9.9.9", 5353, TransportProtocol.Tcp)]
    [InlineData("tls://dns.google", "dns.google", 853, TransportProtocol.Tcp)]
    [InlineData("quic+local://dns.adguard.com", "dns.adguard.com", 853, TransportProtocol.Udp)]
    [InlineData("[2606:4700::1111]:53", "2606:4700::1111", 53, TransportProtocol.Udp)]
    public void Parses_dns_server_forms(string addr, string host, int port, TransportProtocol proto)
    {
        Assert.True(CoreConfigParser.TryDnsEndpoint(addr, null, null, out var h, out var p, out var pr));
        Assert.Equal(host, h);
        Assert.Equal(port, p);
        Assert.Equal(proto, pr);
    }

    [Theory]
    [InlineData("fakedns")]
    [InlineData("localhost")]
    [InlineData("dhcp://auto")]
    public void Ignores_non_remote_servers(string addr) =>
        Assert.False(CoreConfigParser.TryDnsEndpoint(addr, null, null, out _, out _, out _));

    [Fact]
    public void Xray_config_dns_servers_become_core_endpoints()
    {
        var json = """
        {"dns":{"servers":["https://cloudflare-dns.com/dns-query","localhost",{"address":"8.8.4.4","port":53},"fakedns"]},
         "outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"srv.example.com","port":443}]}},
                      {"protocol":"freedom","tag":"direct"}]}
        """;
        var cfg = CoreConfigParser.Parse(json, "c.json")!;
        Assert.Contains(cfg.Endpoints, e => e is { Host: "cloudflare-dns.com", Port: 443, OutboundTag: "dns" });
        Assert.Contains(cfg.Endpoints, e => e is { Host: "8.8.4.4", Port: 53, Protocol: TransportProtocol.Udp });
        Assert.DoesNotContain(cfg.Endpoints, e => e.Host is "localhost" or "fakedns");
        Assert.Contains(cfg.Endpoints, e => e.Host == "srv.example.com");
    }
}
