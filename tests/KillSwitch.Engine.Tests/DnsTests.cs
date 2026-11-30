using System.Net;
using KillSwitch.Core.Model;
using KillSwitch.Engine.Dns;

namespace KillSwitch.Engine.Tests;

public class DnsTests
{
    [Fact]
    public void Doh_url_must_be_https_with_ip_literal()
    {
        Assert.Throws<ArgumentException>(() => new DohClient("http://1.1.1.1/dns-query"));
        Assert.Throws<ArgumentException>(() => new DohClient("https://cloudflare-dns.com/dns-query"));
        Assert.Equal(IPAddress.Parse("1.1.1.1"), new DohClient("https://1.1.1.1/dns-query").ResolverAddress);
        Assert.Equal(IPAddress.Parse("2606:4700:4700::1111"), new DohClient("https://[2606:4700:4700::1111]/dns-query").ResolverAddress);
    }

    [Fact]
    public void Parses_a_and_aaaa_and_ignores_cname_and_mismatched_types()
    {
        var answers = DohClient.Parse("""
            { "Status": 0, "Answer": [
              { "name": "vpn.example.com", "type": 5, "TTL": 300, "data": "edge.example.net." },
              { "name": "edge.example.net", "type": 1, "TTL": 120, "data": "203.0.113.10" },
              { "name": "edge.example.net", "type": 28, "TTL": 60, "data": "2001:db8::10" },
              { "name": "bad", "type": 1, "TTL": 60, "data": "2001:db8::bad" } ] }
            """);
        Assert.Equal(["203.0.113.10", "2001:db8::10"], answers.Select(a => a.Address.ToString()));
        Assert.Equal(TimeSpan.FromSeconds(120), answers[0].Ttl);
    }

    [Fact]
    public void Nxdomain_returns_nothing() => Assert.Empty(DohClient.Parse("""{ "Status": 3 }"""));

    [Theory]
    [InlineData("vpn.example.com", true)]
    [InlineData("a-b.c", true)]
    [InlineData("-bad.com", false)]
    [InlineData("bad..com", false)]
    [InlineData("has space.com", false)]
    [InlineData("x.com/evil?", false)]
    public void Host_name_validation(string host, bool ok) => Assert.Equal(ok, DohClient.IsValidHostName(host));

    private sealed class FakeDoh(Func<string, IReadOnlyList<DnsAnswer>> answer) : IDohClient
    {
        public int Calls;
        public IPAddress ResolverAddress => IPAddress.Parse("1.1.1.1");
        public Task<IReadOnlyList<DnsAnswer>> ResolveAsync(string host, IPAddress? bind, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(answer(host));
        }
    }

    private sealed class ManualTime : TimeProvider
    {
        public DateTimeOffset Now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static readonly ServerEndpoint Ep = new("vpn.example.com", 443, TransportProtocol.Tcp, "p");

    [Fact]
    public async Task Ip_literals_bypass_dns()
    {
        var doh = new FakeDoh(_ => throw new InvalidOperationException());
        var r = new EndpointResolver(doh, null);
        var res = await r.ResolveAsync([new ServerEndpoint("203.0.113.1", 443, TransportProtocol.Udp, "p")], null, default);
        Assert.Equal(0, doh.Calls);
        Assert.Equal(new ResolvedEndpoint(IPAddress.Parse("203.0.113.1"), 443, TransportProtocol.Udp), Assert.Single(res.Resolved));
    }

    [Fact]
    public async Task Cache_is_used_until_ttl_then_refreshed()
    {
        var time = new ManualTime();
        var doh = new FakeDoh(_ => [new DnsAnswer(IPAddress.Parse("203.0.113.10"), TimeSpan.FromMinutes(5))]);
        var r = new EndpointResolver(doh, null, time);
        await r.ResolveAsync([Ep], null, default);
        await r.ResolveAsync([Ep], null, default);
        Assert.Equal(1, doh.Calls);
        time.Now += TimeSpan.FromMinutes(6);
        await r.ResolveAsync([Ep], null, default);
        Assert.Equal(2, doh.Calls);
    }

    [Fact]
    public async Task Stale_cache_used_when_refresh_fails_and_persisted_across_restarts()
    {
        var file = Path.Combine(Path.GetTempPath(), $"ks-dns-{Guid.NewGuid():N}.json");
        try
        {
            var time = new ManualTime();
            await new EndpointResolver(new FakeDoh(_ => [new DnsAnswer(IPAddress.Parse("203.0.113.10"), TimeSpan.FromMinutes(1))]), file, time)
                .ResolveAsync([Ep], null, default);

            time.Now += TimeSpan.FromHours(1);
            var failing = new EndpointResolver(new FakeDoh(_ => throw new HttpRequestException("blocked")), file, time);
            var res = await failing.ResolveAsync([Ep], null, default);
            Assert.Equal("203.0.113.10", Assert.Single(res.Resolved).Address.ToString());
            Assert.Contains(res.Warnings, w => w.Contains("stale"));
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public async Task No_cache_and_failure_gives_no_endpoint()
    {
        var r = new EndpointResolver(new FakeDoh(_ => throw new HttpRequestException("down")), null);
        var res = await r.ResolveAsync([Ep], null, default);
        Assert.Empty(res.Resolved);
        Assert.NotEmpty(res.Warnings);
    }
}
