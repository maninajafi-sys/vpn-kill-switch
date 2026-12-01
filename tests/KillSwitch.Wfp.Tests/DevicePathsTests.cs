using KillSwitch.Wfp.NetEvents;

namespace KillSwitch.Wfp.Tests;

public class DevicePathsTests
{
    [Fact]
    public void System_drive_device_path_becomes_drive_letter_path()
    {
        // Build the device path for the Windows directory the same way WFP reports it (lower case).
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows); // e.g. C:\Windows
        var drive = windir[..2];
        var dos = DevicePaths.ToDosPath(@"\device\" + "x");
        Assert.Equal(@"\device\x", dos); // unknown device: unchanged

        var exe = Path.Combine(windir, "System32", "svchost.exe");
        var device = DeviceOf(drive);
        Assert.Equal(exe, DevicePaths.ToDosPath(device + exe[2..]), ignoreCase: true);
    }

    [Fact]
    public void Non_device_strings_are_returned_unchanged() =>
        Assert.Equal("System", DevicePaths.ToDosPath("System"));

    private static string DeviceOf(string drive)
    {
        var sb = new System.Text.StringBuilder(1024);
        QueryDosDevice(drive, sb, sb.Capacity);
        return sb.ToString().ToLowerInvariant();
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern uint QueryDosDevice(string deviceName, System.Text.StringBuilder targetPath, int maxLength);
}
