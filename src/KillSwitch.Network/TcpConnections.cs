using System.Net;
using System.Runtime.InteropServices;
using KillSwitch.Network.Interop;

namespace KillSwitch.Network;

public sealed record TcpConnection(int Pid, IPEndPoint Local, IPEndPoint Remote, bool Established);

public interface ITcpConnectionTable
{
    IReadOnlyList<TcpConnection> GetConnections(int pid);
}

/// <summary>Live TCP connections per process (GetExtendedTcpTable). UDP has no remote endpoint in the OS table.</summary>
public sealed class TcpConnectionTable : ITcpConnectionTable
{
    private const int MIB_TCP_STATE_ESTAB = 5;

    public IReadOnlyList<TcpConnection> GetConnections(int pid)
    {
        var result = new List<TcpConnection>();
        Read(IpHelper.AF_INET, 24, result, pid, ParseV4);
        Read(IpHelper.AF_INET6, 56, result, pid, ParseV6);
        return result;
    }

    private delegate TcpConnection RowParser(IntPtr row);

    private static void Read(int af, int rowSize, List<TcpConnection> result, int pid, RowParser parse)
    {
        var size = 0;
        IpHelper.GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, IpHelper.TCP_TABLE_OWNER_PID_ALL, 0);
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                var rc = IpHelper.GetExtendedTcpTable(buf, ref size, false, af, IpHelper.TCP_TABLE_OWNER_PID_ALL, 0);
                if (rc == IpHelper.ERROR_INSUFFICIENT_BUFFER) continue;
                if (rc != IpHelper.NO_ERROR) return;
                var count = Marshal.ReadInt32(buf);
                for (var i = 0; i < count; i++)
                {
                    var c = parse(buf + 4 + i * rowSize);
                    if (c.Pid == pid) result.Add(c);
                }
                return;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
    }

    private static ushort Port(uint raw) => (ushort)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));

    private static TcpConnection ParseV4(IntPtr r)
    {
        var state = Marshal.ReadInt32(r);
        var la = (uint)Marshal.ReadInt32(r, 4);
        var lp = (uint)Marshal.ReadInt32(r, 8);
        var ra = (uint)Marshal.ReadInt32(r, 12);
        var rp = (uint)Marshal.ReadInt32(r, 16);
        var pid = Marshal.ReadInt32(r, 20);
        return new TcpConnection(pid,
            new IPEndPoint(new IPAddress(la), Port(lp)),
            new IPEndPoint(new IPAddress(ra), Port(rp)),
            state == MIB_TCP_STATE_ESTAB);
    }

    private static TcpConnection ParseV6(IntPtr r)
    {
        var local = new byte[16];
        var remote = new byte[16];
        Marshal.Copy(r, local, 0, 16);
        var lscope = (uint)Marshal.ReadInt32(r, 16);
        var lp = (uint)Marshal.ReadInt32(r, 20);
        Marshal.Copy(r + 24, remote, 0, 16);
        var rscope = (uint)Marshal.ReadInt32(r, 40);
        var rp = (uint)Marshal.ReadInt32(r, 44);
        var state = Marshal.ReadInt32(r, 48);
        var pid = Marshal.ReadInt32(r, 52);
        return new TcpConnection(pid,
            new IPEndPoint(new IPAddress(local, lscope), Port(lp)),
            new IPEndPoint(new IPAddress(remote, rscope), Port(rp)),
            state == MIB_TCP_STATE_ESTAB);
    }
}
