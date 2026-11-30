using System.Runtime.InteropServices;

namespace KillSwitch.Network.Interop;

internal static class IpHelper
{
    public const ushort AF_UNSPEC = 0;
    public const int AF_INET = 2;
    public const int AF_INET6 = 23;
    public const int TCP_TABLE_OWNER_PID_ALL = 5;
    public const uint ERROR_INSUFFICIENT_BUFFER = 122;
    public const uint NO_ERROR = 0;

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void MibChangeCallback(IntPtr callerContext, IntPtr row, int notificationType);

    [DllImport("iphlpapi.dll")]
    public static extern uint ConvertInterfaceGuidToLuid(ref Guid interfaceGuid, out ulong luid);

    [DllImport("iphlpapi.dll")]
    public static extern uint GetBestInterfaceEx(byte[] destAddr, out uint bestIfIndex);

    [DllImport("iphlpapi.dll")]
    public static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, int reserved);

    [DllImport("iphlpapi.dll")]
    public static extern uint NotifyIpInterfaceChange(ushort family, MibChangeCallback callback, IntPtr context,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification, ref IntPtr handle);

    [DllImport("iphlpapi.dll")]
    public static extern uint NotifyRouteChange2(ushort family, MibChangeCallback callback, IntPtr context,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification, ref IntPtr handle);

    [DllImport("iphlpapi.dll")]
    public static extern uint NotifyUnicastIpAddressChange(ushort family, MibChangeCallback callback, IntPtr context,
        [MarshalAs(UnmanagedType.U1)] bool initialNotification, ref IntPtr handle);

    [DllImport("iphlpapi.dll")]
    public static extern uint CancelMibChangeNotify2(IntPtr handle);
}
