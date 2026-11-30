using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using KillSwitch.App.Services;
using KillSwitch.Ipc;

namespace KillSwitch.App.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly IpcClient _ipc;
    private SettingsDto? _loaded;

    public SettingsViewModel(IpcClient ipc) => _ipc = ipc;

    // Dashboard (per user)
    [ObservableProperty] private bool _closeMinimizesToTray = true;
    [ObservableProperty] private bool _startWithWindows;
    [ObservableProperty] private bool _startMinimized = true;

    // Service
    [ObservableProperty] private bool _autoEnableOnV2rayNStart;
    [ObservableProperty] private bool _requireAdminForDisable;
    [ObservableProperty] private bool _logBlockedConnections;
    [ObservableProperty] private bool _allowPrivateEndpoints;
    [ObservableProperty] private bool _enableBootTimeFilters = true;
    [ObservableProperty] private string _v2rayNDirectory = "";
    [ObservableProperty] private string _tunInterfaceName = "";
    [ObservableProperty] private string _dohUrl = "";
    [ObservableProperty] private string _manualCorePath = "";
    [ObservableProperty] private string _manualEndpoints = "";
    [ObservableProperty] private bool _callerIsAdmin;
    [ObservableProperty] private bool _vpnAppFullAccess = true;
    [ObservableProperty] private string _protectedApps = "";
    [ObservableProperty] private string? _message;
    [ObservableProperty] private bool _serviceAvailable;

    public async Task LoadAsync()
    {
        var gui = GuiSettings.Load();
        CloseMinimizesToTray = gui.CloseBehavior == CloseBehavior.MinimizeToTray;
        StartMinimized = gui.StartMinimized;
        StartWithWindows = StartupRegistration.IsEnabled();

        try
        {
            var resp = await _ipc.SendAsync(new IpcRequest(IpcCommand.GetSettings));
            if (resp.Settings is { } s) Fill(s);
            ServiceAvailable = true;
        }
        catch (Exception ex)
        {
            ServiceAvailable = false;
            Message = $"Service not reachable; only dashboard settings can be changed. ({ex.Message})";
        }
    }

    private void Fill(SettingsDto s)
    {
        _loaded = s;
        AutoEnableOnV2rayNStart = s.AutoEnableOnV2rayNStart;
        RequireAdminForDisable = s.RequireAdminForDisable;
        LogBlockedConnections = s.LogBlockedConnections;
        AllowPrivateEndpoints = s.AllowPrivateEndpoints;
        EnableBootTimeFilters = s.EnableBootTimeFilters;
        V2rayNDirectory = s.V2rayNDirectory ?? "";
        TunInterfaceName = s.TunInterfaceName ?? "";
        DohUrl = s.DohUrl;
        ManualCorePath = s.ManualCorePath ?? "";
        ManualEndpoints = string.Join(Environment.NewLine, s.ManualEndpoints.Select(e => $"{e.Host}:{e.Port}/{e.Protocol.ToLowerInvariant()}"));
        CallerIsAdmin = s.CallerIsAdmin;
        VpnAppFullAccess = s.VpnAppFullAccess ?? true;
        ProtectedApps = string.Join(Environment.NewLine, s.ProtectedApps ?? []);
    }

    /// <returns>true when everything was saved.</returns>
    public async Task<bool> SaveAsync()
    {
        Message = null;
        new GuiSettings
        {
            CloseBehavior = CloseMinimizesToTray ? CloseBehavior.MinimizeToTray : CloseBehavior.ExitAndDisable,
            StartMinimized = StartMinimized,
        }.Save();
        StartupRegistration.Set(StartWithWindows);

        if (!ServiceAvailable || _loaded is null) return true;

        if (!TryParseEndpoints(ManualEndpoints, out var endpoints, out var error))
        {
            Message = error;
            return false;
        }

        var dto = new SettingsDto(AutoEnableOnV2rayNStart, RequireAdminForDisable, LogBlockedConnections, AllowPrivateEndpoints,
            EnableBootTimeFilters, V2rayNDirectory, TunInterfaceName, DohUrl, ManualCorePath, endpoints,
            VpnAppFullAccess: VpnAppFullAccess,
            ProtectedApps: ProtectedApps.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList());
        try
        {
            var resp = await _ipc.SendAsync(new IpcRequest(IpcCommand.UpdateSettings, Settings: dto));
            if (resp.Settings is { } s) Fill(s);
            if (!resp.Ok)
            {
                Message = resp.Error;
                return false;
            }
            if (resp.RestartRequired)
                Message = "Saved. Some changes take effect after the V2rayNKillSwitch service restarts.";
            return true;
        }
        catch (Exception ex)
        {
            Message = $"Could not save: {ex.Message}";
            return false;
        }
    }

    internal static bool TryParseEndpoints(string text, out List<ManualEndpointDto> endpoints, out string? error)
    {
        endpoints = new();
        error = null;
        foreach (var raw in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var slash = raw.LastIndexOf('/');
            var proto = slash > 0 ? raw[(slash + 1)..] : "tcp";
            var hostPort = slash > 0 ? raw[..slash] : raw;
            var colon = hostPort.LastIndexOf(':');
            if (colon <= 0 || !ushort.TryParse(hostPort[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port == 0
                || proto is not ("tcp" or "udp"))
            {
                error = $"Invalid endpoint '{raw}'. Use host:port/tcp or host:port/udp, one per line.";
                return false;
            }
            endpoints.Add(new ManualEndpointDto(hostPort[..colon].Trim('[', ']'), port, proto == "udp" ? "Udp" : "Tcp"));
        }
        return true;
    }
}
