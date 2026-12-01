using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using KillSwitch.Ipc;

namespace KillSwitch.App.ViewModels;

public enum StatusKind { Unknown, Protected, Blocked, Disabled, Error }

/// <summary>
/// Dashboard state. Polls the service once per second. The toggle never assumes success:
/// it always reflects what the service reports after the command completes.
/// </summary>
public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    private const int MaxEvents = 2000;
    private readonly IpcClient _ipc;
    private readonly DispatcherTimer _timer;
    private long _seq;
    private bool _polling;

    public MainViewModel(IpcClient ipc)
    {
        _ipc = ipc;
        EventsView = CollectionViewSource.GetDefaultView(Events);
        EventsView.Filter = o => o is EventItem e && e.SeverityRank >= MinSeverity;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += async (_, _) => await PollAsync();
    }

    /// <summary>Asks the user to confirm turning protection OFF. Set by the view.</summary>
    public Func<string, bool>? ConfirmOff { get; set; }
    public event Action<string, string>? StateChanged;

    public ObservableCollection<EventItem> Events { get; } = new();
    public ICollectionView EventsView { get; }
    public IReadOnlyList<string> SeverityFilters { get; } = ["All", "Warning and above", "Errors only"];

    [ObservableProperty] private bool _serviceReachable;
    [ObservableProperty] private bool _protectionActive;
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private string _state = "Unknown";
    [ObservableProperty] private StatusKind _kind = StatusKind.Unknown;
    [ObservableProperty] private string _headline = "Connecting to service…";
    [ObservableProperty] private string _subline = "";
    [ObservableProperty] private string? _detail;
    [ObservableProperty] private string _lastTransition = "—";
    [ObservableProperty] private string _vpnStatus = "—";
    [ObservableProperty] private string _tunAccess = "—";
    [ObservableProperty] private string _corePath = "—";
    [ObservableProperty] private string _corePathFull = "";
    [ObservableProperty] private string _endpoints = "—";
    [ObservableProperty] private string _tunInterface = "—";
    [ObservableProperty] private string _uplinks = "—";
    [ObservableProperty] private string _v2rayN = "—";
    [ObservableProperty] private string _ipv4Status = "—";
    [ObservableProperty] private string _ipv6Status = "—";
    [ObservableProperty] private string _dnsStatus = "—";
    [ObservableProperty] private string _filterSummary = "—";
    [ObservableProperty] private string? _commandError;
    [ObservableProperty] private int _severityFilterIndex;
    [ObservableProperty] private bool _showLog;
    public ObservableCollection<LeakRow> LeakRows { get; } = new();

    [RelayCommand] private void ToggleLog() => ShowLog = !ShowLog;
    [RelayCommand] private void DismissError() => CommandError = null;

    // ---- Active VPN
    [ObservableProperty] private string _activeVpn = "No VPN detected";
    [ObservableProperty] private string _detectedVpns = "—";
    [ObservableProperty] private bool _vpnDetected;

    // ---- Public IP
    private readonly DateTimeOffset _appStartedUtc = DateTimeOffset.UtcNow;
    [ObservableProperty] private string _publicIp = "—";
    [ObservableProperty] private string _ipLocation = "—";
    [ObservableProperty] private string _ipOrg = "—";
    [ObservableProperty] private int _ipChanges;
    [ObservableProperty] private int _ipChangesSinceAppStart;
    [ObservableProperty] private string _ipMonitorSince = "—";
    [ObservableProperty] private string? _ipWarning;
    [ObservableProperty] private string _ipLastChecked = "—";
    public ObservableCollection<string> IpHistory { get; } = new();

    // ---- Ghost mode
    [ObservableProperty] private bool _ghostEnabled;
    [ObservableProperty] private bool _ghostAlignTimeZone;
    [ObservableProperty] private string _timeZoneStatus = "—";
    [ObservableProperty] private string _geolocationStatus = "—";
    [ObservableProperty] private string _webRtcStatus = "—";
    public ObservableCollection<GhostItemView> GhostItems { get; } = new();
    public Func<string, bool>? ConfirmGhost { get; set; }

    public bool IsGhostOn
    {
        get => GhostEnabled;
        set
        {
            if (value != GhostEnabled) _ = SetGhostAsync(value);
            OnPropertyChanged();
        }
    }

    partial void OnGhostEnabledChanged(bool value) => OnPropertyChanged(nameof(IsGhostOn));

    [RelayCommand]
    public async Task ToggleGhostAsync() => await SetGhostAsync(!GhostEnabled);

    [RelayCommand]
    public Task ToggleKillSwitchAsync() => ToggleAsync(!ProtectionActive);

    public async Task<bool> SetGhostAsync(bool on, bool? align = null)
    {
        if (IsBusy) return false;
        var alignTz = align ?? GhostAlignTimeZone;
        if (on && align is null && ConfirmGhost is { } confirm && !confirm(
                "Turn on Ghost mode?\n\nThese system settings will be changed (all reversible; turning Ghost mode off restores them exactly):\n\n" +
                "• Windows location service: off (blocks HTML5 geolocation from Wi-Fi scanning)\n" +
                "• Chrome / Edge / Brave: websites cannot request location; WebRTC uses only the tunnel interface\n" +
                "• Firefox: websites cannot request location\n" +
                (GhostAlignTimeZone ? "• System time zone: set to match the VPN exit location\n" : "") +
                "\nBrowsers show \"managed by your organization\" while these policies are active. Restart open browsers.\n\n" +
                "Ghost mode reduces identification signals. It cannot hide a VPN from every website (IP reputation, latency)."))
        {
            OnPropertyChanged(nameof(IsGhostOn));
            return false;
        }

        IsBusy = true;
        CommandError = null;
        try
        {
            var resp = await _ipc.SendAsync(new IpcRequest(IpcCommand.SetGhostMode, _seq, GhostEnable: on, GhostAlignTimeZone: alignTz));
            if (resp.Status is { } s) Apply(s);
            if (!resp.Ok) CommandError = resp.Error;
            return resp.Ok;
        }
        catch (Exception ex)
        {
            CommandError = $"Service not reachable: {ex.Message}";
            return false;
        }
        finally
        {
            IsBusy = false;
            OnPropertyChanged(nameof(IsGhostOn));
        }
    }

    partial void OnGhostAlignTimeZoneChanged(bool value)
    {
        // Re-apply with the new option while Ghost mode is on.
        if (GhostEnabled && !_applying) _ = SetGhostAsync(true, value);
    }

    [RelayCommand]
    private async Task RefreshIpAsync()
    {
        try { await _ipc.SendAsync(new IpcRequest(IpcCommand.RefreshPublicIp, _seq)); }
        catch (Exception ex) { CommandError = $"Service not reachable: {ex.Message}"; }
    }

    private bool _applying;

    private int MinSeverity => SeverityFilterIndex switch { 1 => 1, 2 => 2, _ => 0 };
    partial void OnSeverityFilterIndexChanged(int value) => EventsView.Refresh();

    /// <summary>Bound to the big switch. Setting it sends a command; the value shown is always the service's.</summary>
    public bool IsProtectionOn
    {
        get => _pendingProtection ?? ProtectionActive;
        set
        {
            if (value != ProtectionActive) _ = ToggleAsync(value);
            OnPropertyChanged();
        }
    }

    partial void OnProtectionActiveChanged(bool value) => OnPropertyChanged(nameof(IsProtectionOn));

    public void Start()
    {
        _timer.Start();
        _ = PollAsync();
    }

    [RelayCommand]
    public Task TurnOnAsync() => ToggleAsync(true);

    [RelayCommand]
    public Task TurnOffAsync() => ToggleAsync(false);

    private bool? _pendingProtection;

    public async Task<bool> ToggleAsync(bool on)
    {
        if (IsBusy) return false;
        if (!on && ConfirmOff is { } confirm &&
            !confirm("Turn the kill switch OFF?\n\nDirect internet access will be restored and your real IP can be exposed if the VPN drops."))
        {
            OnPropertyChanged(nameof(IsProtectionOn));
            return false;
        }

        IsBusy = true;
        CommandError = null;
        _pendingProtection = on; // show the switch moving at once; the service result decides the final state
        OnPropertyChanged(nameof(IsProtectionOn));
        try
        {
            var resp = await _ipc.SendAsync(new IpcRequest(on ? IpcCommand.Enable : IpcCommand.Disable, _seq));
            if (resp.Status is { } s) Apply(s);
            if (!resp.Ok) CommandError = resp.Error;
            return resp.Ok;
        }
        catch (Exception ex)
        {
            CommandError = $"Service not reachable: {ex.Message}";
            return false;
        }
        finally
        {
            IsBusy = false;
            _pendingProtection = null;
            OnPropertyChanged(nameof(IsProtectionOn));
        }
    }

    [RelayCommand]
    private void CopyLog()
    {
        var text = string.Join(Environment.NewLine, Events.Reverse().Select(e => $"{e.Time}\t{e.Severity}\t{e.Category}\t{e.Message}"));
        System.Windows.Clipboard.SetText(text);
    }

    private async Task PollAsync()
    {
        if (_polling || IsBusy) return;
        _polling = true;
        try
        {
            var resp = await _ipc.SendAsync(new IpcRequest(IpcCommand.GetStatus, _seq));
            if (resp.Status is { } s) Apply(s);
        }
        catch (Exception)
        {
            if (ServiceReachable || Kind == StatusKind.Unknown)
            {
                ServiceReachable = false;
                Kind = StatusKind.Error;
                Headline = "SERVICE NOT REACHABLE";
                Subline = "If protection was ON, direct internet stays blocked by the firewall. Start the VPNKillSwitch service, or use KillSwitch.Recovery.";
            }
        }
        finally
        {
            _polling = false;
        }
    }

    private void Apply(StatusDto s)
    {
        ServiceReachable = true;
        var old = State;
        State = s.State;
        ProtectionActive = s.ProtectionActive;
        Detail = s.Detail;
        LastTransition = s.LastTransitionUtc.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss");
        TunAccess = s.TunAccess;

        (Kind, Headline, Subline) = s.State switch
        {
            "Protected" => (StatusKind.Protected, "PROTECTED", "VPN tunnel verified. Direct connections are blocked."),
            "VpnDisconnected" => (StatusKind.Blocked, "VPN DISCONNECTED", "Internet is blocked until the tunnel is verified again."),
            "Reconnecting" => (StatusKind.Blocked, "RECONNECTING", "Verifying the tunnel. Internet stays blocked meanwhile."),
            "Initializing" => (StatusKind.Blocked, "INITIALIZING", "Installing firewall protection…"),
            "Error" => (StatusKind.Error, "ERROR", "Direct internet stays blocked. See details and the security log."),
            "Disabled" => (StatusKind.Disabled, "DISABLED", "Unprotected: the kill switch is off, so traffic is not protected if the VPN drops."),
            _ => (StatusKind.Unknown, s.State.ToUpperInvariant(), ""),
        };

        VpnStatus = s.State switch
        {
            "Protected" => "Connected (verified)",
            "Reconnecting" => "Reconnecting",
            "VpnDisconnected" => "Disconnected",
            _ => s.TunnelVerified ? "Connected (verified)" : "—",
        };

        if (s.Network is { } n)
        {
            CorePath = n.CorePath is { } cp ? System.IO.Path.GetFileName(cp) : "not detected";
            CorePathFull = n.CorePath ?? "";
            Endpoints = ShortEndpoints(n.Endpoints);
            TunInterface = n.TunAlias is null ? "not detected" : $"{n.TunAlias} (index {n.TunIndex}, LUID {n.TunLuid})";
            Uplinks = n.Uplinks.Count > 0 ? string.Join(", ", n.Uplinks) : "none";
            V2rayN = n.V2rayNDirectory is null ? "not detected" : $"{n.V2rayNDirectory}{(n.V2rayNGuiRunning == true ? " (running)" : "")}";
        }

        if (s.Firewall is { } f)
        {
            Ipv4Status = f.Ipv4Protected ? "Protected (all direct IPv4 blocked)" : "Not protected";
            Ipv6Status = f.Ipv6Protected ? "Protected (all direct IPv6 blocked)" : "Not protected";
            DnsStatus = f.DnsProtected ? "Protected (DNS only through tunnel; DoH/DoT direct blocked)" : "Not protected";
            FilterSummary = $"{f.PersistentFilters} persistent, {f.BootTimeFilters} boot-time, {f.DynamicFilters} runtime";
        }
        else
        {
            Ipv4Status = Ipv6Status = DnsStatus = "Not protected";
            FilterSummary = "none";
        }

        // Active VPN
        var vpns = s.Network?.DetectedVpns ?? [];
        VpnDetected = s.Network?.ActiveVpn is not null || vpns.Count > 0;
        ActiveVpn = s.Network?.ActiveVpn is { } av ? $"{av} is running the VPN" : vpns.Count > 0 ? "VPN software running, not routing traffic" : "No VPN detected";
        DetectedVpns = vpns.Count > 0 ? string.Join("\n", vpns) : "—";

        // Public IP
        if (s.PublicIp is { } ip)
        {
            PublicIp = ip.Ip ?? "unknown";
            IpLocation = string.Join(", ", new[] { ip.City, ip.Country }.Where(x => !string.IsNullOrEmpty(x))) is { Length: > 0 } loc ? loc : "—";
            IpOrg = ip.Org ?? "—";
            IpChanges = ip.Changes;
            IpChangesSinceAppStart = Math.Max(0, ip.History.Count(h => h.TimeUtc >= _appStartedUtc) - (ip.History.Any(h => h.TimeUtc < _appStartedUtc) ? 0 : 1));
            IpMonitorSince = ip.MonitorStartedUtc.LocalDateTime.ToString("yyyy-MM-dd HH:mm");
            IpLastChecked = ip.LastCheckedUtc?.LocalDateTime.ToString("HH:mm:ss") ?? "—";
            IpWarning = ip.Warning;
            TimeZoneStatus = ip.TimeZoneMatches switch
            {
                true => $"Matches VPN location ({ip.TimeZone})",
                false => $"Mismatch: system time zone differs from VPN location ({ip.TimeZone})",
                _ => "Unknown",
            };
            var history = ip.History.AsEnumerable().Reverse().Take(20)
                .Select(h => $"{h.TimeUtc.LocalDateTime:MM-dd HH:mm}   {h.Ip}{(h.Country is null ? "" : $"  ({h.Country})")}").ToList();
            if (!history.SequenceEqual(IpHistory))
            {
                IpHistory.Clear();
                foreach (var h in history) IpHistory.Add(h);
            }
        }

        // Ghost mode
        if (s.Ghost is { } g)
        {
            _applying = true;
            GhostEnabled = g.Enabled;
            if (g.Enabled && !IsBusy) GhostAlignTimeZone = g.AlignTimeZone;
            _applying = false;
            var items = g.Items.Select(i => new GhostItemView(i.Description, i.Applied)).ToList();
            if (!items.SequenceEqual(GhostItems))
            {
                GhostItems.Clear();
                foreach (var i in items) GhostItems.Add(i);
            }
            var geo = g.Items.Where(i => i.Description.Contains("location", StringComparison.OrdinalIgnoreCase)).ToList();
            GeolocationStatus = geo.Count > 0 && geo.All(i => i.Applied) ? "Blocked (Windows + browsers)"
                : geo.Any(i => i.Applied) ? "Partially blocked" : "Allowed (websites may ask for your location)";
            var rtcPolicy = g.Items.Any(i => i.Description.Contains("WebRTC") && i.Applied);
            WebRtcStatus = (s.ProtectionActive, rtcPolicy) switch
            {
                (true, true) => "Protected (network + browser policy)",
                (true, false) => "Real IP blocked at network level",
                (false, true) => "Browser policy only (turn on Kill Switch for full protection)",
                _ => "Not protected",
            };
        }

        foreach (var e in s.Events.OrderBy(e => e.Seq))
        {
            if (e.Seq <= _seq) continue;
            Events.Insert(0, EventItem.From(e));
        }
        while (Events.Count > MaxEvents) Events.RemoveAt(Events.Count - 1);
        _seq = Math.Max(_seq, s.LatestEventSeq);

        bool fw = s.Firewall is not null;
        var rows = new List<LeakRow>
        {
            Net("IPv4", Ipv4Status, fw && s.Firewall!.Ipv4Protected),
            Net("IPv6", Ipv6Status, fw && s.Firewall!.Ipv6Protected),
            Net("DNS", DnsStatus, fw && s.Firewall!.DnsProtected),
            new("WebRTC", WebRtcStatus, WebRtcStatus.StartsWith("Protected") || WebRtcStatus.StartsWith("Real IP") ? true
                : WebRtcStatus.StartsWith("Browser") ? null : false),
            new("Geolocation", GeolocationStatus, GeolocationStatus.StartsWith("Blocked") ? true
                : GeolocationStatus.StartsWith("Partially") ? null : false),
            new("Time zone", TimeZoneStatus, TimeZoneStatus.StartsWith("Matches") ? true
                : TimeZoneStatus.StartsWith("Mismatch") ? false : null),
            Net("Firewall", FilterSummary, fw && s.ProtectionActive),
        };
        // Network rows are the Kill Switch's job: while it is off they are "not applicable", not an alarm.
        LeakRow Net(string label, string text, bool ok) =>
            s.ProtectionActive ? new(label, text, ok) : new(label, "Off: turn on the Kill Switch to protect this", null, Inactive: true);
        if (!rows.SequenceEqual(LeakRows))
        {
            LeakRows.Clear();
            foreach (var r in rows) LeakRows.Add(r);
        }

        // A stale error must not stay on screen once things recover.
        if (old != s.State && s.State is "Protected" or "Disabled") CommandError = null;

        if (old != "Unknown" && old != s.State) StateChanged?.Invoke(old, s.State);
    }

    /// <summary>"Tcp/host:443 [proxy]" list -> "host:443 (+2 more)"; DNS entries are omitted.</summary>
    internal static string ShortEndpoints(IReadOnlyList<string> eps)
    {
        var servers = eps.Where(e => !e.EndsWith("[dns]", StringComparison.OrdinalIgnoreCase))
            .Select(e => { var s = e; var i = s.IndexOf('/'); if (i >= 0) s = s[(i + 1)..]; var b = s.IndexOf(" [", StringComparison.Ordinal); return b > 0 ? s[..b] : s; })
            .Distinct().ToList();
        if (servers.Count == 0) return "none";
        return servers.Count == 1 ? servers[0] : $"{servers[0]} (+{servers.Count - 1} more)";
    }

    public void Dispose() => _timer.Stop();
}
