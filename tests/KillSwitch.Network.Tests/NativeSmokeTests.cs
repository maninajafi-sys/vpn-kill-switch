using System.Net;

namespace KillSwitch.Network.Tests;

/// <summary>Read-only calls against the real OS (no admin, no changes). Verifies interop layouts don't crash.</summary>
public class NativeSmokeTests
{
    [Fact]
    public void Inventory_returns_adapters_with_luids()
    {
        var adapters = new NetworkInventory().GetAdapters();
        Assert.NotEmpty(adapters);
        Assert.All(adapters, a => Assert.NotEqual(0UL, a.Luid));
        Assert.Contains(adapters, a => a.IsLoopback);
    }

    [Fact]
    public void Best_interface_resolves_for_loopback()
    {
        Assert.NotNull(new RoutingInspector().BestInterfaceIndex(IPAddress.Loopback));
    }

    [Fact]
    public void Sockaddr_layouts()
    {
        var v4 = RoutingInspector.ToSockaddr(IPAddress.Parse("1.2.3.4"));
        Assert.Equal(16, v4.Length);
        Assert.Equal(new byte[] { 2, 0, 0, 0, 1, 2, 3, 4 }, v4[..8]);
        var v6 = RoutingInspector.ToSockaddr(IPAddress.Parse("2001:db8::1"));
        Assert.Equal(28, v6.Length);
        Assert.Equal(23, v6[0]);
        Assert.Equal(0x20, v6[8]);
    }

    [Fact]
    public void Tcp_table_reads_own_listener()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new System.Net.Sockets.TcpClient();
        client.Connect(IPAddress.Loopback, port);
        using var accepted = listener.AcceptTcpClient();

        var conns = new TcpConnectionTable().GetConnections(Environment.ProcessId);
        Assert.Contains(conns, c => c.Remote.Port == port && c.Established && IPAddress.IsLoopback(c.Remote.Address));
    }

    [Fact]
    public void Change_monitor_registers_and_unregisters()
    {
        using var m = new NetworkChangeMonitor(Microsoft.Extensions.Logging.Abstractions.NullLogger<NetworkChangeMonitor>.Instance);
        m.Start();
    }
}
