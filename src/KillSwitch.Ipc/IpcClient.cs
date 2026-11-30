using System.IO.Pipes;
using System.Security.Principal;

namespace KillSwitch.Ipc;

/// <summary>Client used by the GUI. One request per connection; the GUI holds no WFP handles.</summary>
public sealed class IpcClient(string pipeName = PipeNames.Control, TimeSpan? timeout = null)
{
    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromSeconds(5);

    public async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken ct = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        // Disable can take longer (verified purge); keep it generous.
        cts.CancelAfter(request.Command == IpcCommand.GetStatus ? _timeout : _timeout * 6);

        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(cts.Token);
        await Framing.WriteAsync(pipe, request, cts.Token);
        return await Framing.ReadAsync<IpcResponse>(pipe, cts.Token);
    }
}
