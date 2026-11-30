using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace KillSwitch.App.Services;

public enum CloseBehavior
{
    /// <summary>Closing the window hides it to the tray; protection is unchanged.</summary>
    MinimizeToTray,
    /// <summary>Closing the window asks to turn protection OFF (verified) and exits.</summary>
    ExitAndDisable,
}

/// <summary>Per-user dashboard preferences (%AppData%). Nothing here affects enforcement.</summary>
public sealed record GuiSettings
{
    public CloseBehavior CloseBehavior { get; init; } = CloseBehavior.MinimizeToTray;
    public bool StartMinimized { get; init; } = true;

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
    private static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "V2rayNKillSwitch", "gui.json");

    public static GuiSettings Load()
    {
        try
        {
            return File.Exists(FilePath) ? JsonSerializer.Deserialize<GuiSettings>(File.ReadAllText(FilePath), Json) ?? new() : new();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return new();
        }
    }

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Json));
    }
}

/// <summary>Starts the dashboard at user logon (HKCU Run). Protection itself starts with the service, independently.</summary>
public static class StartupRegistration
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "V2rayNKillSwitch";

    public static bool IsEnabled()
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKey);
        return key?.GetValue(ValueName) is string;
    }

    public static void Set(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enabled) key.SetValue(ValueName, $"\"{Environment.ProcessPath}\" --tray");
        else key.DeleteValue(ValueName, throwOnMissingValue: false);
    }
}
