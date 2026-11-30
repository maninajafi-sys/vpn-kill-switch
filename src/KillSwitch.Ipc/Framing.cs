using System.Buffers.Binary;
using System.Text.Json;

namespace KillSwitch.Ipc;

/// <summary>Length-prefixed (int32 LE) JSON messages with a hard size limit.</summary>
public static class Framing
{
    public static async Task WriteAsync<T>(Stream stream, T message, CancellationToken ct)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(message, IpcJson.Options);
        if (body.Length > IpcJson.MaxMessageBytes) throw new InvalidDataException("IPC message too large.");
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
        await stream.WriteAsync(header, ct);
        await stream.WriteAsync(body, ct);
        await stream.FlushAsync(ct);
    }

    public static async Task<T> ReadAsync<T>(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, ct);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > IpcJson.MaxMessageBytes) throw new InvalidDataException($"Invalid IPC message length {length}.");
        var body = new byte[length];
        await stream.ReadExactlyAsync(body, ct);
        return JsonSerializer.Deserialize<T>(body, IpcJson.Options) ?? throw new InvalidDataException("Empty IPC message.");
    }
}
