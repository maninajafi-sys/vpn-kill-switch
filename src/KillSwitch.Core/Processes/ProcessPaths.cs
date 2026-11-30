using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace KillSwitch.Core.Processes;

public sealed record RunningProcess(int Pid, string Name, string? ImagePath);

/// <summary>Reads process image paths with PROCESS_QUERY_LIMITED_INFORMATION (works for elevated targets from SYSTEM).</summary>
public static class ProcessPaths
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    public static string? TryGetImagePath(int pid)
    {
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var size = (uint)sb.Capacity;
            return QueryFullProcessImageNameW(h, 0, sb, ref size) ? sb.ToString(0, (int)size) : null;
        }
        finally
        {
            CloseHandle(h);
        }
    }

    public static IReadOnlyList<RunningProcess> FindByName(params string[] names)
    {
        var result = new List<RunningProcess>();
        foreach (var name in names)
        {
            foreach (var p in Process.GetProcessesByName(name))
            {
                using (p)
                    result.Add(new RunningProcess(p.Id, p.ProcessName, TryGetImagePath(p.Id)));
            }
        }
        return result;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint flags, StringBuilder exeName, ref uint size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);
}
