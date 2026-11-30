using System.Text.Json;
using KillSwitch.Core.Model;
using KillSwitch.Core.Processes;
using Microsoft.Extensions.Logging;

namespace KillSwitch.V2rayN;

public sealed record CoreExecutable(CoreKind Kind, string Path, IReadOnlyList<int> RunningPids)
{
    public bool IsRunning => RunningPids.Count > 0;
}

/// <summary>Everything discovered about one v2rayN installation at one point in time.</summary>
public sealed record V2rayNSnapshot(
    string InstallDirectory,
    bool GuiRunning,
    bool? TunEnabledInGui,
    IReadOnlyList<CoreExecutable> Cores,
    IReadOnlyList<CoreConfig> Configs,
    IReadOnlyList<string> Warnings)
{
    /// <summary>Endpoints from configs whose core kind is currently running, paired with that core's executable.</summary>
    public IEnumerable<(CoreExecutable Core, ServerEndpoint Endpoint)> ActiveEndpoints() =>
        from cfg in Configs
        from core in Cores.Where(c => c.Kind == cfg.Kind && c.IsRunning)
        from ep in cfg.Endpoints
        select (core, ep);

    public IEnumerable<string> ExpectedTunNames() => Configs.SelectMany(c => c.TunInterfaceNames).Distinct(StringComparer.OrdinalIgnoreCase);
}

public sealed record V2rayNOptions
{
    /// <summary>Manual override when auto-detection fails.</summary>
    public string? InstallDirectory { get; init; }
    public long MaxConfigBytes { get; init; } = 5 * 1024 * 1024;
}

/// <summary>Finds and reads a v2rayN installation. Strictly read-only.</summary>
public sealed class V2rayNLocator(V2rayNOptions options, ILogger<V2rayNLocator> logger)
{
    private static readonly (CoreKind Kind, string Relative)[] CoreCandidates =
    [
        (CoreKind.Xray, @"bin\xray\xray.exe"),
        (CoreKind.SingBox, @"bin\sing_box\sing-box.exe"),
        (CoreKind.SingBox, @"bin\sing-box\sing-box.exe"),
        (CoreKind.Xray, @"xray.exe"),
        (CoreKind.SingBox, @"sing-box.exe"),
    ];

    public V2rayNSnapshot? Discover()
    {
        var gui = ProcessPaths.FindByName("v2rayN");
        var dir = ResolveInstallDirectory(gui);
        if (dir is null)
        {
            logger.LogWarning("v2rayN installation not found; manual configuration required.");
            return null;
        }
        return Read(dir, guiRunning: gui.Any(g => IsUnder(g.ImagePath, dir)));
    }

    internal string? ResolveInstallDirectory(IReadOnlyList<RunningProcess> gui)
    {
        if (options.InstallDirectory is { } manual)
            return LooksLikeInstall(manual) ? Path.GetFullPath(manual) : null;

        foreach (var g in gui)
        {
            var d = g.ImagePath is null ? null : Path.GetDirectoryName(g.ImagePath);
            if (d is not null && LooksLikeInstall(d)) return d;
        }

        // A running core under a v2rayN tree also reveals the installation.
        foreach (var core in ProcessPaths.FindByName("xray", "sing-box"))
        {
            for (var d = core.ImagePath is null ? null : Path.GetDirectoryName(core.ImagePath);
                 d is not null; d = Path.GetDirectoryName(d))
            {
                if (LooksLikeInstall(d)) return d;
            }
        }
        return null;
    }

    internal static bool LooksLikeInstall(string dir) =>
        Directory.Exists(dir) &&
        (File.Exists(Path.Combine(dir, "v2rayN.exe")) || File.Exists(Path.Combine(dir, "v2rayN"))) &&
        (Directory.Exists(Path.Combine(dir, "bin")) || Directory.Exists(Path.Combine(dir, "guiConfigs")));

    /// <summary>Reads a known installation directory (also used by tests with a fixture tree).</summary>
    public V2rayNSnapshot Read(string dir, bool guiRunning)
    {
        var warnings = new List<string>();
        var running = ProcessPaths.FindByName("xray", "sing-box");

        var cores = new List<CoreExecutable>();
        foreach (var (kind, rel) in CoreCandidates)
        {
            var path = Path.GetFullPath(Path.Combine(dir, rel));
            if (!File.Exists(path) || cores.Any(c => c.Path.Equals(path, StringComparison.OrdinalIgnoreCase))) continue;
            var pids = running.Where(r => string.Equals(r.ImagePath, path, StringComparison.OrdinalIgnoreCase)).Select(r => r.Pid).ToList();
            cores.Add(new CoreExecutable(kind, path, pids));
        }

        foreach (var r in running.Where(r => r.ImagePath is not null && !cores.Any(c => c.Path.Equals(r.ImagePath, StringComparison.OrdinalIgnoreCase))))
            warnings.Add($"Core process {r.Name} (pid {r.Pid}) runs from outside the installation: {r.ImagePath}. It will not be trusted.");

        var configs = new List<CoreConfig>();
        foreach (var file in ConfigFiles(dir))
        {
            try
            {
                var info = new FileInfo(file);
                if (info.Length > options.MaxConfigBytes) { warnings.Add($"Skipped oversized config {file}."); continue; }
                var cfg = CoreConfigParser.Parse(ReadShared(file), file);
                if (cfg is null) continue;
                configs.Add(cfg);
                warnings.AddRange(cfg.Warnings.Select(w => $"{Path.GetFileName(file)}: {w}"));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                warnings.Add($"Could not read {file}: {ex.Message}");
            }
        }

        foreach (var w in warnings) logger.LogWarning("{Warning}", w);
        return new V2rayNSnapshot(dir, guiRunning, ReadTunEnabled(dir, warnings), cores, configs, warnings);
    }

    private static IEnumerable<string> ConfigFiles(string dir)
    {
        var binConfigs = Path.Combine(dir, "binConfigs");
        if (Directory.Exists(binConfigs))
            foreach (var f in Directory.EnumerateFiles(binConfigs, "*.json")) yield return f;
        var legacy = Path.Combine(dir, "config.json");
        if (File.Exists(legacy)) yield return legacy;
    }

    private static bool? ReadTunEnabled(string dir, List<string> warnings)
    {
        var path = Path.Combine(dir, "guiConfigs", "guiNConfig.json");
        if (!File.Exists(path)) return null;
        try
        {
            using var doc = JsonDocument.Parse(ReadShared(path), new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
            return FindBool(doc.RootElement, "EnableTun");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            warnings.Add($"Could not read guiNConfig.json: {ex.Message}");
            return null;
        }
    }

    private static bool? FindBool(JsonElement e, string name)
    {
        if (e.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in e.EnumerateObject())
            {
                if (p.NameEquals(name) && p.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    return p.Value.GetBoolean();
                if (FindBool(p.Value, name) is { } nested) return nested;
            }
        }
        return null;
    }

    /// <summary>Read-only open that never blocks v2rayN from rewriting the file.</summary>
    internal static string ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var sr = new StreamReader(fs);
        return sr.ReadToEnd();
    }

    private static bool IsUnder(string? path, string dir) =>
        path is not null && Path.GetFullPath(path).StartsWith(Path.GetFullPath(dir).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
}
