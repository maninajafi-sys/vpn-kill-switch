using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using KillSwitch.Network.Interop;

namespace KillSwitch.Network;

public interface IRoutingInspector
{
    /// <summary>Interface index Windows would use to reach <paramref name="destination"/>, or null.</summary>
    int? BestInterfaceIndex(IPAddress destination);
}

/// <summary>Asks the stack directly (GetBestInterfaceEx) instead of re-implementing route selection.</summary>
public sealed class RoutingInspector : IRoutingInspector
{
    /// <summary>Public reference destinations used to test where "the internet" is routed.</summary>
    public static readonly IPAddress ReferenceV4 = IPAddress.Parse("1.1.1.1");
    public static readonly IPAddress ReferenceV6 = IPAddress.Parse("2606:4700:4700::1111");

    public int? BestInterfaceIndex(IPAddress destination)
    {
        var sa = ToSockaddr(destination);
        return IpHelper.GetBestInterfaceEx(sa, out var idx) == IpHelper.NO_ERROR ? (int)idx : null;
    }

    internal static byte[] ToSockaddr(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = new byte[16];
            BinaryPrimitives.WriteUInt16LittleEndian(b, IpHelper.AF_INET);
            ip.GetAddressBytes().CopyTo(b, 4);
            return b;
        }
        var b6 = new byte[28];
        BinaryPrimitives.WriteUInt16LittleEndian(b6, IpHelper.AF_INET6);
        ip.GetAddressBytes().CopyTo(b6, 8);
        BinaryPrimitives.WriteUInt32LittleEndian(b6.AsSpan(24), (uint)ip.ScopeId);
        return b6;
    }
}
