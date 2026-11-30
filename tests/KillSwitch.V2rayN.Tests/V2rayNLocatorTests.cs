using KillSwitch.Core.Model;
using Microsoft.Extensions.Logging.Abstractions;

namespace KillSwitch.V2rayN.Tests;

public sealed class V2rayNLocatorTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "ks-v2rayn-" + Guid.NewGuid().ToString("N"));

    public V2rayNLocatorTests()
    {
        Directory.CreateDirectory(Path.Combine(_root, "bin", "xray"));
        Directory.CreateDirectory(Path.Combine(_root, "bin", "sing_box"));
        Directory.CreateDirectory(Path.Combine(_root, "binConfigs"));
        Directory.CreateDirectory(Path.Combine(_root, "guiConfigs"));
        File.WriteAllText(Path.Combine(_root, "v2rayN.exe"), "");
        File.WriteAllText(Path.Combine(_root, "bin", "xray", "xray.exe"), "");
        File.WriteAllText(Path.Combine(_root, "bin", "sing_box", "sing-box.exe"), "");
        File.WriteAllText(Path.Combine(_root, "binConfigs", "config.json"), """
            { "outbounds": [ { "tag": "proxy", "protocol": "vless",
                "settings": { "vnext": [ { "address": "203.0.113.10", "port": 443 } ] } } ] }
            """);
        File.WriteAllText(Path.Combine(_root, "binConfigs", "configPre.json"), """
            { "inbounds": [ { "type": "tun", "interface_name": "singbox_tun" } ],
              "outbounds": [ { "type": "socks", "server": "127.0.0.1", "server_port": 10808 } ] }
            """);
        File.WriteAllText(Path.Combine(_root, "binConfigs", "broken.json"), "{ not json");
        File.WriteAllText(Path.Combine(_root, "guiConfigs", "guiNConfig.json"), """
            { "TunModeItem": { "EnableTun": true, "Stack": "gvisor" } }
            """);
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private V2rayNLocator Locator(string? manual = null) =>
        new(new V2rayNOptions { InstallDirectory = manual }, NullLogger<V2rayNLocator>.Instance);

    [Fact]
    public void Recognises_installation_layout()
    {
        Assert.True(V2rayNLocator.LooksLikeInstall(_root));
        Assert.False(V2rayNLocator.LooksLikeInstall(Path.Combine(_root, "bin")));
    }

    [Fact]
    public void Manual_directory_takes_precedence_and_is_validated()
    {
        Assert.Equal(Path.GetFullPath(_root), Locator(_root).ResolveInstallDirectory([]));
        Assert.Null(Locator(Path.Combine(_root, "binConfigs")).ResolveInstallDirectory([]));
    }

    [Fact]
    public void Reads_cores_configs_tun_and_gui_flag()
    {
        var snap = Locator().Read(_root, guiRunning: false);

        Assert.Contains(snap.Cores, c => c.Kind == CoreKind.Xray && c.Path.EndsWith(@"bin\xray\xray.exe"));
        Assert.Contains(snap.Cores, c => c.Kind == CoreKind.SingBox);
        Assert.Equal(2, snap.Configs.Count);
        Assert.Equal(["singbox_tun"], snap.ExpectedTunNames());
        Assert.True(snap.TunEnabledInGui);
        Assert.Contains(snap.Warnings, w => w.Contains("broken.json"));
    }

    [Fact]
    public void Endpoints_are_active_only_while_their_core_runs()
    {
        var snap = Locator().Read(_root, guiRunning: false);
        Assert.Empty(snap.ActiveEndpoints()); // fixture cores are not running

        var running = snap with
        {
            Cores = snap.Cores.Select(c => c.Kind == CoreKind.Xray ? c with { RunningPids = [1234] } : c).ToList(),
        };
        var (core, ep) = Assert.Single(running.ActiveEndpoints());
        Assert.Equal(CoreKind.Xray, core.Kind);
        Assert.Equal("203.0.113.10", ep.Host);
    }

    [Fact]
    public void Reading_never_modifies_the_installation()
    {
        var before = Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories)
            .ToDictionary(f => f, f => (File.GetLastWriteTimeUtc(f), new FileInfo(f).Length));

        Locator().Read(_root, guiRunning: false);

        var after = Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories)
            .ToDictionary(f => f, f => (File.GetLastWriteTimeUtc(f), new FileInfo(f).Length));
        Assert.Equal(before, after);
    }

    [Fact]
    public void Reads_files_that_v2rayN_holds_open_for_writing()
    {
        var path = Path.Combine(_root, "binConfigs", "config.json");
        using var writer = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        Assert.NotEmpty(V2rayNLocator.ReadShared(path));
    }
}
