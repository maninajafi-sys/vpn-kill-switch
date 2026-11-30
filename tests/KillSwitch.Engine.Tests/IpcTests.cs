using System.Buffers.Binary;
using KillSwitch.Ipc;

namespace KillSwitch.Engine.Tests;

public class IpcTests
{
    [Fact]
    public async Task Request_round_trips()
    {
        using var ms = new MemoryStream();
        await Framing.WriteAsync(ms, new IpcRequest(IpcCommand.Disable, 42), default);
        ms.Position = 0;
        var back = await Framing.ReadAsync<IpcRequest>(ms, default);
        Assert.Equal(new IpcRequest(IpcCommand.Disable, 42), back);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(IpcJson.MaxMessageBytes + 1)]
    public async Task Rejects_invalid_lengths(int length)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, length);
        using var ms = new MemoryStream(header);
        await Assert.ThrowsAsync<InvalidDataException>(() => Framing.ReadAsync<IpcRequest>(ms, default));
    }

    [Fact]
    public async Task Truncated_message_throws()
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, 100);
        using var ms = new MemoryStream([.. header, 1, 2, 3]);
        await Assert.ThrowsAsync<EndOfStreamException>(() => Framing.ReadAsync<IpcRequest>(ms, default));
    }

    [Fact]
    public void Protection_flags_follow_baseline()
    {
        Assert.True(new FirewallDto(true, 26, 26, 4).DnsProtected);
        Assert.False(new FirewallDto(false, 0, 0, 0).Ipv6Protected);
    }
}
