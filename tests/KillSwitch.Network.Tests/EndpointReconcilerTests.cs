using System.Net;
using KillSwitch.Core.Model;

namespace KillSwitch.Network.Tests;

public class EndpointReconcilerTests
{
    private static ResolvedEndpoint Tcp(string ip, ushort port) => new(IPAddress.Parse(ip), port, TransportProtocol.Tcp);
    private static ResolvedEndpoint Udp(string ip, ushort port) => new(IPAddress.Parse(ip), port, TransportProtocol.Udp);

    private static TcpConnection Live(string ip, ushort port, bool established = true) =>
        new(42, new IPEndPoint(IPAddress.Parse("192.168.1.20"), 50000), new IPEndPoint(IPAddress.Parse(ip), port), established);

    [Fact]
    public void No_live_connections_uses_configuration()
    {
        var r = EndpointReconciler.Reconcile([Tcp("203.0.113.1", 443), Tcp("203.0.113.2", 443)], []);
        Assert.Equal(2, r.Allowed.Count);
    }

    [Fact]
    public void Live_subset_narrows_tcp_endpoints()
    {
        var r = EndpointReconciler.Reconcile(
            [Tcp("203.0.113.1", 443), Tcp("203.0.113.2", 443), Udp("203.0.113.3", 8443)],
            [Live("203.0.113.1", 443)]);
        Assert.Equal([Tcp("203.0.113.1", 443), Udp("203.0.113.3", 8443)], r.Allowed);
    }

    [Fact]
    public void Live_connection_outside_configuration_is_never_permitted()
    {
        var r = EndpointReconciler.Reconcile([Tcp("203.0.113.1", 443)], [Live("198.51.100.66", 443), Live("203.0.113.1", 443)]);
        Assert.DoesNotContain(r.Allowed, e => e.Address.Equals(IPAddress.Parse("198.51.100.66")));
        Assert.Single(r.UnexpectedLiveConnections);
        Assert.NotEmpty(r.Notes);
    }

    [Fact]
    public void Same_ip_different_port_is_not_a_match()
    {
        var r = EndpointReconciler.Reconcile([Tcp("203.0.113.1", 443)], [Live("203.0.113.1", 8443)]);
        Assert.Equal([Tcp("203.0.113.1", 443)], r.Allowed); // falls back to config, does not add 8443
        Assert.Single(r.UnexpectedLiveConnections);
    }

    [Fact]
    public void Non_established_and_loopback_connections_are_ignored()
    {
        var r = EndpointReconciler.Reconcile([Tcp("203.0.113.1", 443)], [Live("203.0.113.9", 443, established: false), Live("127.0.0.1", 10808)]);
        Assert.Empty(r.UnexpectedLiveConnections);
    }

    [Fact]
    public void Ipv4_mapped_addresses_match()
    {
        var r = EndpointReconciler.Reconcile([Tcp("203.0.113.1", 443), Tcp("203.0.113.2", 443)], [Live("::ffff:203.0.113.1", 443)]);
        Assert.Equal([Tcp("203.0.113.1", 443)], r.Allowed);
    }
}
