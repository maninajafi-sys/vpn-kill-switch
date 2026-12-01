using System.Runtime.InteropServices;
using System.Text;

namespace KillSwitch.Wfp.NetEvents;

/// <summary>
/// WFP app IDs are NT device paths ("\device\harddiskvolume3\users\x\app.exe"). Converts them to
/// drive-letter paths for the security log. Unknown prefixes are returned unchanged.
/// </summary>
public static class DevicePaths
{
    private static Dictionary<string, string>? _map;
    private static DateTime _mapAt;
    private static readonly object Gate = new();

    public static string ToDosPath(string devicePath)
    {
        if (string.IsNullOrEmpty(devicePath) || !devicePath.StartsWith(@"\device\", StringComparison.OrdinalIgnoreCase))
            return devicePath;
        foreach (var (device, drive) in Map())
        {
            if (devicePath.StartsWith(device + @"\", StringComparison.OrdinalIgnoreCase))
                return drive + devicePath[device.Length..];
        }
        return devicePath;
    }

    /// <summary>Device name -> drive letter ("\Device\HarddiskVolume3" -> "C:"), refreshed every 5 minutes.</summary>
    private static Dictionary<string, string> Map()
    {
        lock (Gate)
        {
            if (_map is not null && DateTime.UtcNow - _mapAt < TimeSpan.FromMinutes(5)) return _map;
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var buffer = new StringBuilder(1024);
            foreach (var drive in Environment.GetLogicalDrives())
            {
                var letter = drive.TrimEnd('\\');
                buffer.Clear();
                if (QueryDosDevice(letter, buffer, buffer.Capacity) != 0)
                    map.TryAdd(buffer.ToString(), letter);
            }
            _map = map;
            _mapAt = DateTime.UtcNow;
            return map;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string deviceName, StringBuilder targetPath, int maxLength);
}
