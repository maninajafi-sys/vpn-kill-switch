using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using KillSwitch.Engine;
using KillSwitch.Ipc;

namespace KillSwitch.Service;

/// <summary>
/// Local control channel for the unelevated GUI.
/// ACL: SYSTEM/Administrators full; interactive users read/write; network logons denied.
/// The caller's identity is checked per request and recorded with every ON/OFF.
/// </summary>
internal sealed class PipeServer(ProtectionEngine engine, SecurityLog log, SettingsHolder settingsHolder, StatusMapper mapper,
    KillSwitch.Engine.Privacy.GhostMode ghost, KillSwitch.Engine.PublicIp.PublicIpMonitor ipMonitor, IpMonitorHost ipHost, ILogger<PipeServer> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = NamedPipeServerStreamAcl.Create(PipeNames.Control, PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous,
                    0, 0, BuildSecurity());
                await pipe.WaitForConnectionAsync(stoppingToken);
                var connected = pipe;
                pipe = null;
                _ = Task.Run(() => HandleAsync(connected, stoppingToken), stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Pipe server error.");
                await Task.Delay(500, stoppingToken);
            }
            finally
            {
                pipe?.Dispose();
            }
        }
    }

    private async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using var _ = pipe;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(60));

            var request = await Framing.ReadAsync<IpcRequest>(pipe, timeout.Token);
            var (user, isAdmin) = ClientIdentity(pipe);
            var response = await DispatchAsync(request, user, isAdmin, timeout.Token);
            await Framing.WriteAsync(pipe, response, timeout.Token);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException)
        {
            logger.LogDebug(ex, "Client disconnected.");
        }
        catch (Exception ex)
        {
            // Never fail silently: the GUI would only see "service not reachable".
            log.Error(SecurityCategory.Service, $"IPC request failed: {ex.GetType().Name}: {ex.Message}");
            logger.LogError(ex, "IPC request failed.");
            try { await Framing.WriteAsync(pipe, new IpcResponse(false, $"{ex.GetType().Name}: {ex.Message}", null), CancellationToken.None); }
            catch (Exception) { /* client gone */ }
        }
    }

    private async Task<IpcResponse> DispatchAsync(IpcRequest request, string user, bool isAdmin, CancellationToken ct)
    {
        CommandResult? result = null;
        switch (request.Command)
        {
            case IpcCommand.GetStatus:
                break;
            case IpcCommand.Enable:
                result = await engine.EnableAsync(user, ct);
                break;
            case IpcCommand.SetGhostMode:
                if (request.GhostEnable)
                {
                    ghost.Enable(request.GhostAlignTimeZone, ipMonitor.Current?.TimeZone, user);
                    // Exit location unknown yet: check the IP now instead of waiting for the next 60 s cycle.
                    if (request.GhostAlignTimeZone && ipMonitor.Current?.TimeZone is null) ipHost.RefreshNow();
                }
                else
                {
                    ghost.Disable(user);
                }
                break;
            case IpcCommand.RefreshPublicIp:
                ipHost.RefreshNow();
                break;
            case IpcCommand.GetSettings:
                return new IpcResponse(true, null, null, SettingsMapper.ToDto(settingsHolder.Current, isAdmin));
            case IpcCommand.UpdateSettings:
                return UpdateSettings(request.Settings, user, isAdmin);
            case IpcCommand.Disable:
                if (settingsHolder.Current.RequireAdminForDisable && !isAdmin)
                {
                    log.Warning(SecurityCategory.Service, $"OFF request from non-administrator {user} refused (RequireAdminForDisable).");
                    return new IpcResponse(false, "Administrator rights are required to turn the kill switch off.",
                        mapper.ToDto(engine.Status, request.SinceEventSeq));
                }
                result = await engine.DisableAsync(user, ct);
                break;
            default:
                return new IpcResponse(false, "Unknown command.", null);
        }
        return new IpcResponse(result?.Ok ?? true, result?.Error, mapper.ToDto(engine.Status, request.SinceEventSeq));
    }

    private IpcResponse UpdateSettings(SettingsDto? dto, string user, bool isAdmin)
    {
        var current = settingsHolder.Current;
        if (dto is null) return new IpcResponse(false, "No settings supplied.", null, SettingsMapper.ToDto(current, isAdmin));

        ServiceSettings next;
        try
        {
            next = SettingsMapper.Apply(current, dto);
            _ = new KillSwitch.Engine.Dns.DohClient(next.DohUrl);
            foreach (var e in next.ManualEndpoints)
                if (e.Port == 0 || string.IsNullOrWhiteSpace(e.Host)) throw new ArgumentException($"Invalid manual endpoint {e.Host}:{e.Port}.");
            if (next.ManualCorePath is { } p && !Path.IsPathFullyQualified(p)) throw new ArgumentException("Manual core path must be absolute.");
            foreach (var a in next.ProtectedApps)
                if (!Path.IsPathFullyQualified(a) || !File.Exists(a)) throw new ArgumentException($"Protected app not found: {a}");
            // The persistent baseline is built from this list; changing it under active protection would leave stale blocks.
            if (!current.ProtectedApps.SequenceEqual(next.ProtectedApps, StringComparer.OrdinalIgnoreCase) && engine.Status.ProtectionActive)
                throw new ArgumentException("Turn the kill switch OFF before changing per-app protection, then turn it ON again.");
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or UriFormatException)
        {
            return new IpcResponse(false, ex.Message, null, SettingsMapper.ToDto(current, isAdmin));
        }

        var adminOnly = SettingsAuthorization.AdminOnlyChanges(current, next);
        if (adminOnly.Count > 0 && !isAdmin)
        {
            log.Warning(SecurityCategory.Service, $"Settings change by non-administrator {user} refused: {string.Join(", ", adminOnly)}.");
            return new IpcResponse(false, $"Administrator rights are required to change: {string.Join(", ", adminOnly)}.",
                null, SettingsMapper.ToDto(current, isAdmin));
        }

        var restart = SettingsAuthorization.RequiresRestart(current, next);
        settingsHolder.Update(next);
        log.Info(SecurityCategory.Service, $"Settings changed by {user}{(adminOnly.Count > 0 ? $" ({string.Join(", ", adminOnly)})" : "")}" +
                                           (restart ? "; some changes take effect after the service restarts." : "."));
        return new IpcResponse(true, null, null, SettingsMapper.ToDto(next, isAdmin), restart);
    }

    private static (string User, bool IsAdmin) ClientIdentity(NamedPipeServerStream pipe)
    {
        // No impersonation: RunAsClient leaked an identification-level token into the engine work
        // that followed (WFP 0x6D8, TLS chain errors, registry SecurityException). Read the client
        // process token instead.
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid)) return ("unknown", false);
        var proc = OpenProcess(0x1000 /* QUERY_LIMITED_INFORMATION */, false, pid);
        if (proc == IntPtr.Zero) return ("unknown", false);
        try
        {
            if (!OpenProcessToken(proc, 0x000A /* TOKEN_QUERY | TOKEN_DUPLICATE (WindowsIdentity duplicates it) */, out var token)) return ("unknown", false);
            try
            {
                using var id = new WindowsIdentity(token);
                return (id.Name, new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator));
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(proc); }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint clientProcessId);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    private static PipeSecurity BuildSecurity()
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return sec;
    }
}
