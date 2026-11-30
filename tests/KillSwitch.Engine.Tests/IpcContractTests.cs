using KillSwitch.Ipc;

namespace KillSwitch.Engine.Tests;

/// <summary>Every IPC message must round-trip; a serialization failure makes the service drop the GUI's connection.</summary>
public class IpcContractTests
{
    [Fact]
    public async Task Full_status_round_trips()
    {
        var status = new StatusDto("Protected", true, DateTimeOffset.UtcNow, "detail", true, ["f"], "All",
            new NetworkDto("core", ["TCP/1.2.3.4:443"], "tun", "0x1", 5, ["Wi-Fi"], @"C:\v2rayN", true, "v2rayN", ["v2rayN (routing internet)"]),
            new FirewallDto(true, 22, 22, 4),
            [new EventDto(1, DateTimeOffset.UtcNow, "Info", "State", "m")], 1,
            new PublicIpDto("203.0.113.1", "DE", "Berlin", "Org", "Europe/Berlin", true, 2, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "warn",
                [new IpHistoryDto(DateTimeOffset.UtcNow, "203.0.113.1", "DE")]),
            new GhostDto(true, false, [new GhostItemDto("x", true)]));
        var resp = new IpcResponse(true, null, status);

        using var ms = new MemoryStream();
        await Framing.WriteAsync(ms, resp, default);
        ms.Position = 0;
        var back = await Framing.ReadAsync<IpcResponse>(ms, default);
        Assert.Equal("203.0.113.1", back.Status!.PublicIp!.Ip);
        Assert.True(back.Status.Ghost!.Enabled);
    }

    [Fact]
    public async Task Minimal_request_from_older_clients_deserializes()
    {
        var body = System.Text.Encoding.UTF8.GetBytes("""{"command":"GetStatus","sinceEventSeq":0}""");
        using var ms = new MemoryStream();
        ms.Write(BitConverter.GetBytes(body.Length));
        ms.Write(body);
        ms.Position = 0;
        var req = await Framing.ReadAsync<IpcRequest>(ms, default);
        Assert.Equal(IpcCommand.GetStatus, req.Command);
    }
}
