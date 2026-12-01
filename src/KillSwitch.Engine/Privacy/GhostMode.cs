using System.Diagnostics;
using System.Text.Json;
using Microsoft.Win32;

namespace KillSwitch.Engine.Privacy;

/// <summary>HKLM registry access (abstracted for tests).</summary>
public interface IRegistryAccess
{
    /// <returns>(exists, value, kind)</returns>
    (bool Exists, object? Value, RegistryValueKind Kind) Get(string keyPath, string name);
    void Set(string keyPath, string name, object value, RegistryValueKind kind);
    void Delete(string keyPath, string name);
}

public sealed class WindowsRegistryAccess : IRegistryAccess
{
    public (bool, object?, RegistryValueKind) Get(string keyPath, string name)
    {
        using var key = Registry.LocalMachine.OpenSubKey(keyPath);
        if (key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not { } v) return (false, null, RegistryValueKind.Unknown);
        return (true, v, key.GetValueKind(name));
    }

    public void Set(string keyPath, string name, object value, RegistryValueKind kind)
    {
        using var key = Registry.LocalMachine.CreateSubKey(keyPath, writable: true);
        key.SetValue(name, value, kind);
    }

    public void Delete(string keyPath, string name)
    {
        using var key = Registry.LocalMachine.OpenSubKey(keyPath, writable: true);
        key?.DeleteValue(name, throwOnMissingValue: false);
    }
}

public interface ITimeZoneAccess
{
    string CurrentWindowsId { get; }
    void Set(string windowsId);
}

public sealed class WindowsTimeZoneAccess : ITimeZoneAccess
{
    public string CurrentWindowsId
    {
        get
        {
            TimeZoneInfo.ClearCachedData();
            return TimeZoneInfo.Local.Id;
        }
    }

    public void Set(string windowsId)
    {
        // Validate against the system list before passing anything to tzutil.
        _ = TimeZoneInfo.FindSystemTimeZoneById(windowsId);
        using var p = Process.Start(new ProcessStartInfo("tzutil.exe")
        {
            ArgumentList = { "/s", windowsId },
            UseShellExecute = false,
            CreateNoWindow = true,
        })!;
        p.WaitForExit(10_000);
        if (p.ExitCode != 0) throw new InvalidOperationException($"tzutil failed with {p.ExitCode}.");
        // TimeZoneInfo.Local is cached per process; without this the service keeps reporting the old zone
        // (the dashboard showed "Mismatch" although the clock had already changed).
        TimeZoneInfo.ClearCachedData();
    }
}

public sealed record GhostSetting(string Id, string Description, string KeyPath, string Name, object Value, RegistryValueKind Kind);

public sealed record RegistryBackup(string KeyPath, string Name, bool Existed, string? Value, RegistryValueKind Kind);

public sealed record GhostState
{
    public bool Enabled { get; init; }
    public bool AlignTimeZone { get; init; }
    public DateTimeOffset? ChangedUtc { get; init; }
    public string? ChangedBy { get; init; }
    public List<RegistryBackup> Backups { get; init; } = new();
    public string? OriginalTimeZone { get; init; }
}

public sealed record GhostItemStatus(string Id, string Description, bool Applied);

/// <summary>
/// "Ghost mode": reversible privacy hardening against non-IP identification (see PRIVACY-HARDENING.md).
/// Every value is backed up before it is changed and restored exactly (or deleted) on revert.
/// It reduces detection signals; it cannot make a VPN undetectable (IP reputation, latency...).
/// </summary>
public sealed class GhostMode
{
    public static readonly IReadOnlyList<GhostSetting> Settings = BuildSettings();

    private static IReadOnlyList<GhostSetting> BuildSettings()
    {
        var list = new List<GhostSetting>
        {
            new("windows-location", "Windows location service off (blocks HTML5 geolocation via Wi-Fi scanning)",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "Value", "Deny", RegistryValueKind.String),
            new("firefox-geolocation", "Firefox: block websites from requesting location",
                @"SOFTWARE\Policies\Mozilla\Firefox\Permissions\Location", "BlockNewRequests", 1, RegistryValueKind.DWord),
        };
        foreach (var (browser, key) in new[]
                 {
                     ("Chrome", @"SOFTWARE\Policies\Google\Chrome"),
                     ("Edge", @"SOFTWARE\Policies\Microsoft\Edge"),
                     ("Brave", @"SOFTWARE\Policies\BraveSoftware\Brave"),
                 })
        {
            list.Add(new($"{browser.ToLowerInvariant()}-geolocation", $"{browser}: block websites from requesting location",
                key, "DefaultGeolocationSetting", 2, RegistryValueKind.DWord));
            list.Add(new($"{browser.ToLowerInvariant()}-webrtc", $"{browser}: WebRTC uses only the public (tunnel) interface",
                key, "WebRtcIPHandlingPolicy", "default_public_interface_only", RegistryValueKind.String));
        }
        return list;
    }

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    private readonly IRegistryAccess _reg;
    private readonly ITimeZoneAccess _tz;
    private readonly string? _stateFile;
    private readonly SecurityLog _log;
    private readonly object _gate = new();
    private GhostState _state;

    public GhostMode(IRegistryAccess registry, ITimeZoneAccess timeZone, string? stateFile, SecurityLog log)
    {
        _reg = registry;
        _tz = timeZone;
        _stateFile = stateFile;
        _log = log;
        _state = Load();
    }

    public GhostState State { get { lock (_gate) return _state; } }

    /// <summary>Overridable for tests. Default checks App Paths and the usual machine/per-user install folders.</summary>
    public Func<string, bool> IsBrowserInstalled { get; init; } = DetectBrowser;

    internal static string? BrowserOf(string id) => id.Split('-')[0] switch
    {
        "chrome" => "chrome", "edge" => "edge", "brave" => "brave", "firefox" => "firefox", _ => null,
    };

    private static readonly Dictionary<string, (string Exe, string[] Rel)> BrowserFiles = new()
    {
        ["chrome"] = ("chrome.exe", [@"Google\Chrome\Application\chrome.exe"]),
        ["edge"] = ("msedge.exe", [@"Microsoft\Edge\Application\msedge.exe"]),
        ["brave"] = ("brave.exe", [@"BraveSoftware\Brave-Browser\Application\brave.exe"]),
        ["firefox"] = ("firefox.exe", [@"Mozilla Firefox\firefox.exe"]),
    };

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (bool, DateTime)> BrowserCache = new();

    private static bool DetectBrowser(string browser)
    {
        if (BrowserCache.TryGetValue(browser, out var c) && DateTime.UtcNow - c.Item2 < TimeSpan.FromMinutes(2)) return c.Item1;
        var found = false;
        try
        {
            var (exe, rel) = BrowserFiles[browser];
            using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}"))
                if (k?.GetValue(null) is string p && File.Exists(p.Trim('"'))) found = true;
            var roots = new List<string>
            {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            };
            var users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
            if (Directory.Exists(users))
                foreach (var u in Directory.EnumerateDirectories(users))
                {
                    roots.Add(Path.Combine(u, "AppData", "Local"));
                    roots.Add(Path.Combine(u, "AppData", "Local", "Programs"));
                }
            found = found || roots.Where(r => !string.IsNullOrEmpty(r)).Any(r => rel.Any(x => File.Exists(Path.Combine(r, x))));
        }
        catch { /* treat as not found */ }
        BrowserCache[browser] = (found, DateTime.UtcNow);
        return found;
    }

    public IReadOnlyList<GhostItemStatus> Items()
    {
        lock (_gate)
        {
            // Policies are applied for every supported browser (harmless if absent, and covers later installs),
            // but only installed browsers are listed.
            return Settings.Where(s => BrowserOf(s.Id) is not { } b || IsBrowserInstalled(b)).Select(s =>
            {
                var (exists, value, _) = _reg.Get(s.KeyPath, s.Name);
                return new GhostItemStatus(s.Id, s.Description, exists && Equals(Normalize(value), Normalize(s.Value)));
            }).ToList();
        }
    }

    public void Enable(bool alignTimeZone, string? exitIanaTimeZone, string user)
    {
        lock (_gate)
        {
            var backups = _state.Backups.ToList();
            foreach (var s in Settings)
            {
                if (!backups.Any(b => b.KeyPath == s.KeyPath && b.Name == s.Name))
                {
                    var (exists, value, kind) = _reg.Get(s.KeyPath, s.Name);
                    backups.Add(new RegistryBackup(s.KeyPath, s.Name, exists, Serialize(value), kind));
                }
            }
            // Persist backups BEFORE changing anything so a crash mid-way can still be reverted.
            _state = _state with { Backups = backups, Enabled = true, AlignTimeZone = alignTimeZone, ChangedUtc = DateTimeOffset.UtcNow, ChangedBy = user };
            Save();

            foreach (var s in Settings)
            {
                try { _reg.Set(s.KeyPath, s.Name, s.Value, s.Kind); }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
                {
                    _log.Warning(SecurityCategory.Service, $"Ghost mode: could not apply '{s.Id}': {ex.Message}");
                }
            }
            _log.Info(SecurityCategory.Service, $"Ghost mode ON by {user}: location and WebRTC hardening applied. Restart browsers to take effect.");
            if (alignTimeZone) AlignTimeZoneCore(exitIanaTimeZone);
            else if (_state.OriginalTimeZone is { } original)
            {
                try { _tz.Set(original); _log.Info(SecurityCategory.Service, $"Ghost mode: time zone restored to {original}."); }
                catch (Exception ex) { _log.Warning(SecurityCategory.Service, $"Ghost mode: could not restore time zone: {ex.Message}"); }
                _state = _state with { OriginalTimeZone = null };
                Save();
            }
        }
    }

    public void Disable(string user)
    {
        lock (_gate)
        {
            foreach (var b in _state.Backups)
            {
                try
                {
                    if (b.Existed && Deserialize(b.Value, b.Kind) is { } v) _reg.Set(b.KeyPath, b.Name, v, b.Kind);
                    else _reg.Delete(b.KeyPath, b.Name);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
                {
                    _log.Warning(SecurityCategory.Service, $"Ghost mode: could not restore {b.KeyPath}\\{b.Name}: {ex.Message}");
                }
            }
            if (_state.OriginalTimeZone is { } original)
            {
                try
                {
                    _tz.Set(original);
                    _log.Info(SecurityCategory.Service, $"Ghost mode: time zone restored to {original}.");
                }
                catch (Exception ex) { _log.Warning(SecurityCategory.Service, $"Ghost mode: could not restore time zone: {ex.Message}"); }
            }
            _state = new GhostState { ChangedUtc = DateTimeOffset.UtcNow, ChangedBy = user };
            Save();
            _log.Info(SecurityCategory.Service, $"Ghost mode OFF by {user}: all changed settings restored.");
        }
    }

    /// <summary>Called when the exit IP's time zone becomes known or changes.</summary>
    public void OnExitTimeZone(string? ianaTimeZone)
    {
        lock (_gate)
        {
            if (_state.Enabled && _state.AlignTimeZone) AlignTimeZoneCore(ianaTimeZone);
        }
    }

    private void AlignTimeZoneCore(string? iana)
    {
        if (string.IsNullOrEmpty(iana))
        {
            _log.Warning(SecurityCategory.Service, "Ghost mode: VPN exit time zone not known yet (public IP not checked); time zone will be aligned after the next IP check.");
            return;
        }
        if (!TimeZoneInfo.TryConvertIanaIdToWindowsId(iana, out var windowsId))
        {
            _log.Warning(SecurityCategory.Service, $"Ghost mode: no Windows time zone for '{iana}'.");
            return;
        }
        var current = _tz.CurrentWindowsId;
        if (string.Equals(current, windowsId, StringComparison.OrdinalIgnoreCase)) return;
        if (_state.OriginalTimeZone is null)
        {
            _state = _state with { OriginalTimeZone = current };
            Save();
        }
        try
        {
            _tz.Set(windowsId);
            _log.Info(SecurityCategory.Service, $"Ghost mode: time zone set to {windowsId} to match the VPN exit location.");
        }
        catch (Exception ex)
        {
            _log.Warning(SecurityCategory.Service, $"Ghost mode: could not set time zone {windowsId}: {ex.Message}");
        }
    }

    private static object? Normalize(object? v) => v switch { int i => (long)i, uint u => (long)u, _ => v };

    private static string? Serialize(object? v) => v switch
    {
        null => null,
        string[] arr => JsonSerializer.Serialize(arr),
        byte[] bytes => Convert.ToBase64String(bytes),
        _ => Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture),
    };

    private static object? Deserialize(string? s, RegistryValueKind kind) => s is null ? null : kind switch
    {
        RegistryValueKind.DWord => int.Parse(s, System.Globalization.CultureInfo.InvariantCulture),
        RegistryValueKind.QWord => long.Parse(s, System.Globalization.CultureInfo.InvariantCulture),
        RegistryValueKind.MultiString => JsonSerializer.Deserialize<string[]>(s),
        RegistryValueKind.Binary => Convert.FromBase64String(s),
        _ => s,
    };

    private GhostState Load()
    {
        try
        {
            if (_stateFile is not null && File.Exists(_stateFile))
                return JsonSerializer.Deserialize<GhostState>(File.ReadAllText(_stateFile), Json) ?? new GhostState();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { }
        return new GhostState();
    }

    private void Save()
    {
        if (_stateFile is null) return;
        Directory.CreateDirectory(Path.GetDirectoryName(_stateFile)!);
        var tmp = _stateFile + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_state, Json));
        File.Move(tmp, _stateFile, overwrite: true);
    }
}
