using System.Net;
using KillSwitch.Core.Model;
using KillSwitch.Wfp.NetEvents;
using Microsoft.Extensions.Logging.Abstractions;

namespace KillSwitch.Engine.Tests;

public class SettingsAndReporterTests
{
    [Fact]
    public void Non_admin_may_only_change_convenience_options()
    {
        var cur = new ServiceSettings();
        Assert.Empty(SettingsAuthorization.AdminOnlyChanges(cur, cur with { AutoEnableOnV2rayNStart = true }));
    }

    public static TheoryData<string, ServiceSettings> TrafficAffecting => new()
    {
        { "V2rayNDirectory", new ServiceSettings { V2rayNDirectory = @"C:\evil" } },
        { "TunInterfaceName", new ServiceSettings { TunInterfaceName = "Wi-Fi" } },
        { "DohUrl", new ServiceSettings { DohUrl = "https://9.9.9.9/dns-query" } },
        { "ManualCorePath", new ServiceSettings { ManualCorePath = @"C:\x.exe" } },
        { "ManualEndpoints", new ServiceSettings { ManualEndpoints = [new ManualEndpoint("203.0.113.1", 443, TransportProtocol.Tcp)] } },
        { "RequireAdminForDisable", new ServiceSettings { RequireAdminForDisable = true } },
        { "AllowPrivateEndpoints", new ServiceSettings { AllowPrivateEndpoints = true } },
        { "EnableBootTimeFilters", new ServiceSettings { EnableBootTimeFilters = false } },
        { "LogBlockedConnections", new ServiceSettings { LogBlockedConnections = true } },
    };

    [Theory]
    [MemberData(nameof(TrafficAffecting))]
    public void Traffic_affecting_changes_require_admin(string field, ServiceSettings next) =>
        Assert.Contains(field, SettingsAuthorization.AdminOnlyChanges(new ServiceSettings(), next));

    [Fact]
    public void Restart_required_only_for_startup_settings()
    {
        var cur = new ServiceSettings();
        Assert.False(SettingsAuthorization.RequiresRestart(cur, cur with { TunInterfaceName = "x", AutoEnableOnV2rayNStart = true }));
        Assert.True(SettingsAuthorization.RequiresRestart(cur, cur with { DohUrl = "https://9.9.9.9/dns-query" }));
    }

    [Fact]
    public void Settings_round_trip_through_store()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ks-settings-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new SettingsStore(dir);
            var s = new ServiceSettings { AutoEnableOnV2rayNStart = true, ManualEndpoints = [new ManualEndpoint("vpn.example.com", 8443, TransportProtocol.Udp)] };
            store.Save(s);
            var back = store.Load();
            Assert.True(back.AutoEnableOnV2rayNStart);
            Assert.Equal(s.ManualEndpoints, back.ManualEndpoints);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Blocked_connections_are_aggregated_and_rate_limited()
    {
        var log = new SecurityLog(NullLogger<SecurityLog>.Instance, null);
        using var reporter = new BlockedConnectionReporter(log, new FakeFirewall(), TimeSpan.FromHours(1));
        var ip = IPAddress.Parse("142.250.1.1");
        for (var i = 0; i < 5; i++)
            reporter.OnBlocked(new BlockedConnection(DateTimeOffset.UtcNow, 1, "chrome.exe", ip, 443, 6));
        reporter.OnBlocked(new BlockedConnection(DateTimeOffset.UtcNow, 1, "svchost.exe", IPAddress.Parse("8.8.8.8"), 53, 17));
        reporter.Flush();

        var events = log.Since(0).Where(e => e.Category == SecurityCategory.Connection).ToList();
        Assert.Equal(2, events.Count);
        Assert.Contains(events, e => e.Message.Contains("chrome.exe → 142.250.1.1:443 TCP (×5)"));
        Assert.Contains(events, e => e.Message.Contains("svchost.exe → 8.8.8.8:53 UDP"));
    }

    [Fact]
    public void Dashboard_has_no_firewall_dependency()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "KillSwitch.slnx"))) dir = dir.Parent;
        var csproj = File.ReadAllText(Path.Combine(dir!.FullName, "src", "KillSwitch.App", "KillSwitch.App.csproj"));
        Assert.DoesNotContain("KillSwitch.Wfp", csproj);
        Assert.DoesNotContain("KillSwitch.Engine", csproj);
        Assert.Contains("asInvoker", File.ReadAllText(Path.Combine(dir.FullName, "src", "KillSwitch.App", "app.manifest")));
    }
}
