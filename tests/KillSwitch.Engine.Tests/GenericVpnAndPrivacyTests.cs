using System.Net;
using System.Net.NetworkInformation;
using KillSwitch.Core.Processes;
using KillSwitch.Engine.Privacy;
using KillSwitch.Engine.PublicIp;
using KillSwitch.Engine.Vpn;
using KillSwitch.Network;
using KillSwitch.Wfp.Model;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;

namespace KillSwitch.Engine.Tests;

public class GenericVpnAndPrivacyTests
{
    private sealed class FakeProcesses(params RunningProcess[] procs) : IProcessSource
    {
        public IReadOnlyList<RunningProcess> FindByName(params string[] names) =>
            procs.Where(p => names.Contains(p.Name, StringComparer.OrdinalIgnoreCase)).ToList();
    }

    private static NetworkAdapter Adapter(string alias, string desc, ulong luid, int index) =>
        new(Guid.NewGuid(), luid, index, index, alias, desc, NetworkInterfaceType.Unknown, OperationalStatus.Up, [IPAddress.Parse("10.66.0.2")], []);

    // ------------------------------------------------------------------ VPN detection

    [Fact]
    public void Detects_wireguard_as_the_vpn_routing_internet()
    {
        var wgAdapter = Adapter("office", "WireGuard Tunnel", (53UL << 48) | 1, 40);
        var tun = TunDetector.Detect([wgAdapter], [], 40);
        var detector = new VpnDetector(new FakeProcesses(new RunningProcess(10, "wireguard", @"C:\Program Files\WireGuard\wireguard.exe")));

        var vpn = Assert.Single(detector.Detect([wgAdapter], tun));
        Assert.Equal("WireGuard", vpn.Name);
        Assert.True(vpn.CarriesInternetRoute);
        Assert.Single(vpn.TrustedProcesses);
    }

    [Fact]
    public void Proxy_cores_never_get_trusted_processes()
    {
        var detector = new VpnDetector(new FakeProcesses(new RunningProcess(11, "xray", @"C:\v2rayN\bin\xray\xray.exe")));
        var vpn = Assert.Single(detector.Detect([], new TunDetection(TunMatchKind.None, null, [], "")));
        Assert.Equal(VpnKind.ProxyCore, vpn.Kind);
        Assert.Empty(vpn.TrustedProcesses);
    }

    [Fact]
    public void Route_carrying_vpn_is_listed_first()
    {
        var warp = Adapter("CloudflareWARP", "Cloudflare WARP Interface Tunnel", (53UL << 48) | 2, 50);
        var detector = new VpnDetector(new FakeProcesses(
            new RunningProcess(1, "v2rayN", @"C:\v2rayN\v2rayN.exe"),
            new RunningProcess(2, "warp-svc", @"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe")));
        var list = detector.Detect([warp], TunDetector.Detect([warp], [], 50));
        Assert.Equal("Cloudflare WARP", list[0].Name);
    }

    [Theory]
    [InlineData(@"C:\Program Files\WireGuard\wireguard.exe", true)]
    [InlineData(@"C:\Users\bob\Downloads\wireguard.exe", false)]
    [InlineData(@"C:\ProgramData\evil\openvpn.exe", false)]
    [InlineData(@"relative\wireguard.exe", false)]
    public void Auto_trust_only_from_admin_only_locations(string path, bool expected) =>
        Assert.Equal(expected, TrustedLocations.IsProtectedLocation(path));

    [Fact]
    public async Task Trusted_tunnel_app_is_granted_and_proxy_without_endpoints_is_not()
    {
        var r = new Rig();
        var app = Path.Combine(AppContext.BaseDirectory, "fake-xray.exe"); // any existing file works for verification
        r.Obs.CoreRunning = false;
        r.Obs.TrustedApps = [app];
        await r.Engine.EnableAsync("alice", default);
        var permitted = Assert.Single(r.Fw.Permits!.TrustedTunnelApps);
        Assert.Equal(app, permitted.FullPath, ignoreCase: true);
        Assert.Empty(r.Fw.Permits.Cores);
    }

    // ------------------------------------------------------------------ public IP monitor

    private static IpObservation Obs(string ip, int minute) =>
        new(new DateTimeOffset(2026, 1, 1, 0, minute, 0, TimeSpan.Zero), IPAddress.Parse(ip), "DE", "Berlin", "Europe/Berlin", "Hetzner");

    [Fact]
    public void Counts_only_real_changes_and_warns_at_threshold()
    {
        var m = new PublicIpMonitor(warningThreshold: 2);
        Assert.Null(m.Record(Obs("203.0.113.1", 0)));
        Assert.Null(m.Record(Obs("203.0.113.1", 1)));
        Assert.Equal(0, m.Changes);
        Assert.NotNull(m.Record(Obs("203.0.113.2", 2)));
        Assert.Null(m.Warning);
        m.Record(Obs("203.0.113.3", 3));
        Assert.Equal(2, m.Changes);
        Assert.Contains("static", m.Warning);
        Assert.Equal(3, m.History.Count);
    }

    [Fact]
    public void Parses_ipapi_fallback_response()
    {
        var obs = HttpPublicIpSource.ParseIpApi("""
            {"ip":"46.4.79.184","city":"Falkenstein","country_name":"Germany","timezone":"Europe/Berlin","org":"Hetzner Online GmbH"}
            """, DateTimeOffset.UtcNow);
        Assert.Equal("46.4.79.184", obs!.Address.ToString());
        Assert.Equal("Europe/Berlin", obs.TimeZone);
        Assert.Equal("Germany", obs.Country);
        Assert.Null(HttpPublicIpSource.ParseIpApi("""{"error":true,"reason":"RateLimited"}""", DateTimeOffset.UtcNow));
    }

    [Fact]
    public void Parses_ipwhois_response()
    {
        var obs = HttpPublicIpSource.Parse("""
            {"ip":"203.0.113.7","success":true,"country":"Germany","city":"Frankfurt","timezone":{"id":"Europe/Berlin"},"connection":{"org":"Example GmbH"}}
            """, DateTimeOffset.UtcNow);
        Assert.Equal("203.0.113.7", obs!.Address.ToString());
        Assert.Equal("Europe/Berlin", obs.TimeZone);
        Assert.Equal("Example GmbH", obs.Org);
        Assert.Null(HttpPublicIpSource.Parse("""{"success":false}""", DateTimeOffset.UtcNow));
    }

    [Fact]
    public void Time_zone_comparison()
    {
        var utc = TimeZoneInfo.Utc;
        Assert.True(PublicIpMonitor.TimeZoneMatches("Etc/UTC", utc));
        Assert.False(PublicIpMonitor.TimeZoneMatches("Asia/Tokyo", utc));
        Assert.Null(PublicIpMonitor.TimeZoneMatches(null, utc));
    }

    // ------------------------------------------------------------------ Ghost mode

    private sealed class FakeRegistry : IRegistryAccess
    {
        public readonly Dictionary<(string, string), (object Value, RegistryValueKind Kind)> Values = new();
        public (bool, object?, RegistryValueKind) Get(string k, string n) =>
            Values.TryGetValue((k, n), out var v) ? (true, v.Value, v.Kind) : (false, null, RegistryValueKind.Unknown);
        public void Set(string k, string n, object value, RegistryValueKind kind) => Values[(k, n)] = (value, kind);
        public void Delete(string k, string n) => Values.Remove((k, n));
    }

    private sealed class FakeTz : ITimeZoneAccess
    {
        public string CurrentWindowsId { get; set; } = "Iran Standard Time";
        public void Set(string windowsId) => CurrentWindowsId = windowsId;
    }

    private static readonly SecurityLog Log = new(NullLogger<SecurityLog>.Instance, null);

    [Fact]
    public void Enable_applies_every_setting_and_disable_restores_exact_previous_state()
    {
        var reg = new FakeRegistry();
        var locationKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
        reg.Set(locationKey, "Value", "Allow", RegistryValueKind.String);   // pre-existing user value
        var before = reg.Values.ToDictionary(kv => kv.Key, kv => kv.Value);

        var ghost = new GhostMode(reg, new FakeTz(), null, Log);
        ghost.Enable(alignTimeZone: false, null, "alice");
        Assert.All(ghost.Items(), i => Assert.True(i.Applied, i.Id));
        Assert.Equal("Deny", reg.Values[(locationKey, "Value")].Value);

        ghost.Disable("alice");
        Assert.Equal(before, reg.Values);                  // values that did not exist are deleted again
        Assert.All(ghost.Items(), i => Assert.False(i.Applied, i.Id));
        Assert.False(ghost.State.Enabled);
    }

    [Fact]
    public void Enabling_twice_keeps_the_original_backup()
    {
        var reg = new FakeRegistry();
        var ghost = new GhostMode(reg, new FakeTz(), null, Log);
        ghost.Enable(false, null, "a");
        ghost.Enable(false, null, "a"); // must not back up the ghost values as "originals"
        ghost.Disable("a");
        Assert.Empty(reg.Values);
    }

    [Fact]
    public void Time_zone_alignment_is_reverted()
    {
        var tz = new FakeTz();
        var ghost = new GhostMode(new FakeRegistry(), tz, null, Log);
        ghost.Enable(alignTimeZone: true, "Europe/Berlin", "alice");
        Assert.Equal("W. Europe Standard Time", tz.CurrentWindowsId);
        ghost.OnExitTimeZone("Asia/Tokyo");
        Assert.Equal("Tokyo Standard Time", tz.CurrentWindowsId);
        ghost.Disable("alice");
        Assert.Equal("Iran Standard Time", tz.CurrentWindowsId);
    }

    [Fact]
    public void Ghost_state_survives_restart_so_revert_still_works()
    {
        var file = Path.Combine(Path.GetTempPath(), $"ks-ghost-{Guid.NewGuid():N}.json");
        try
        {
            var reg = new FakeRegistry();
            new GhostMode(reg, new FakeTz(), file, Log).Enable(false, null, "a");
            var afterRestart = new GhostMode(reg, new FakeTz(), file, Log);
            Assert.True(afterRestart.State.Enabled);
            afterRestart.Disable("a");
            Assert.Empty(reg.Values);
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void Ghost_mode_never_touches_firewall_or_network_settings()
    {
        Assert.All(GhostMode.Settings, s =>
        {
            Assert.DoesNotContain("Firewall", s.KeyPath, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Tcpip", s.KeyPath, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("BFE", s.KeyPath, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public void Source_files_have_no_encoding_damage()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "KillSwitch.slnx"))) dir = dir.Parent;
        var bad = Directory.EnumerateFiles(Path.Combine(dir!.FullName, "src"), "*.*", SearchOption.AllDirectories)
            .Where(f => f.EndsWith(".cs") || f.EndsWith(".xaml"))
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
            .Where(f => File.ReadAllText(f).Contains("\u00E2\u20AC"))
            .ToList();
        Assert.True(bad.Count == 0, "Mojibake in: " + string.Join(", ", bad));
    }
}
