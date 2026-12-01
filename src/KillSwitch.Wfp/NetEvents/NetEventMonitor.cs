using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using KillSwitch.Wfp.Engine;
using Microsoft.Extensions.Logging;

namespace KillSwitch.Wfp.NetEvents;

public sealed record BlockedConnection(DateTimeOffset TimeUtc, ulong FilterId, string? Application, IPAddress? Remote, ushort RemotePort, byte Protocol);

/// <summary>
/// Reports connections dropped by WFP (FwpmNetEventSubscribe0, classify-drop events).
/// Opt-in: the FWPM_NET_EVENT1 offsets below follow the x64 SDK headers but must be verified on the
/// target Windows builds before enabling by default (see PHASE4.md). Events are read defensively:
/// the type is validated before any pointer inside the event is dereferenced.
/// </summary>
public sealed class NetEventMonitor : IDisposable
{
    // FWPM_NET_EVENT_HEADER1 (x64)
    private const int OffTimeStamp = 0, OffFlags = 8, OffIpVersion = 12, OffProtocol = 16;
    private const int OffRemoteAddr = 36, OffRemotePort = 54, OffAppIdSize = 64, OffAppIdData = 72;
    private const int HeaderSize = 144;
    // FWPM_NET_EVENT1
    private const int OffType = HeaderSize, OffUnionPtr = HeaderSize + 8;

    private const uint FlagProtocolSet = 0x1, FlagRemoteAddrSet = 0x4, FlagRemotePortSet = 0x10, FlagAppIdSet = 0x20;
    private const int TypeClassifyDrop = 3;
    private const int FWP_IP_VERSION_V4 = 0, FWP_IP_VERSION_V6 = 1;

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void NetEventCallback(IntPtr context, IntPtr netEvent);

    [StructLayout(LayoutKind.Sequential)]
    private struct EnumTemplate
    {
        public long startTime;
        public long endTime;
        public uint numFilterConditions;
        public IntPtr filterCondition;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Subscription
    {
        public IntPtr enumTemplate;
        public uint flags;
        public Guid sessionKey;
    }

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmNetEventSubscribe0(IntPtr engine, ref Subscription subscription, NetEventCallback callback, IntPtr context, out IntPtr eventsHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmNetEventUnsubscribe0(IntPtr engine, IntPtr eventsHandle);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(string? server, uint authn, IntPtr authIdentity, IntPtr session, out IntPtr engine);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engine);

    private readonly Func<IReadOnlySet<ulong>> _ownedFilterIds;
    private readonly Action<BlockedConnection> _onBlocked;
    private readonly ILogger _log;
    private NetEventCallback? _callback;
    private IntPtr _engine, _subscription, _template;

    public NetEventMonitor(Func<IReadOnlySet<ulong>> ownedFilterIds, Action<BlockedConnection> onBlocked, ILogger logger)
    {
        _ownedFilterIds = ownedFilterIds;
        _onBlocked = onBlocked;
        _log = logger;
    }

    public void Start()
    {
        if (_engine != IntPtr.Zero) return;
        Check(FwpmEngineOpen0(null, Interop.WfpConst.RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out _engine), "FwpmEngineOpen0");

        _template = Marshal.AllocHGlobal(Marshal.SizeOf<EnumTemplate>());
        Marshal.StructureToPtr(new EnumTemplate { startTime = 0, endTime = long.MaxValue }, _template, false);
        var sub = new Subscription { enumTemplate = _template };
        _callback = OnEvent;
        Check(FwpmNetEventSubscribe0(_engine, ref sub, _callback, IntPtr.Zero, out _subscription), "FwpmNetEventSubscribe0");
        _log.LogInformation("Subscribed to WFP drop events.");
    }

    private void OnEvent(IntPtr context, IntPtr ev)
    {
        try
        {
            if (ev == IntPtr.Zero) return;
            var type = Marshal.ReadInt32(ev, OffType);
            if (type != TypeClassifyDrop) return;
            var drop = Marshal.ReadIntPtr(ev, OffUnionPtr);
            if (drop == IntPtr.Zero) return;
            var filterId = (ulong)Marshal.ReadInt64(drop, 0); // FWPM_NET_EVENT_CLASSIFY_DROP1.filterId
            if (!_ownedFilterIds().Contains(filterId)) return;

            var flags = (uint)Marshal.ReadInt32(ev, OffFlags);
            var time = DateTimeOffset.FromFileTime(Marshal.ReadInt64(ev, OffTimeStamp)).ToUniversalTime();
            byte proto = (flags & FlagProtocolSet) != 0 ? Marshal.ReadByte(ev, OffProtocol) : (byte)0;
            ushort port = (flags & FlagRemotePortSet) != 0 ? (ushort)Marshal.ReadInt16(ev, OffRemotePort) : (ushort)0;

            IPAddress? remote = null;
            if ((flags & FlagRemoteAddrSet) != 0)
            {
                var version = Marshal.ReadInt32(ev, OffIpVersion);
                if (version == FWP_IP_VERSION_V4)
                {
                    var host = (uint)Marshal.ReadInt32(ev, OffRemoteAddr); // host byte order
                    var b = new byte[4];
                    BinaryPrimitives.WriteUInt32BigEndian(b, host);
                    remote = new IPAddress(b);
                }
                else if (version == FWP_IP_VERSION_V6)
                {
                    var b = new byte[16];
                    Marshal.Copy(ev + OffRemoteAddr, b, 0, 16);
                    remote = new IPAddress(b);
                }
            }

            string? app = null;
            if ((flags & FlagAppIdSet) != 0)
            {
                var size = Marshal.ReadInt32(ev, OffAppIdSize);
                var data = Marshal.ReadIntPtr(ev, OffAppIdData);
                if (data != IntPtr.Zero && size is > 2 and < 4096)
                    app = DevicePaths.ToDosPath(Marshal.PtrToStringUni(data, size / 2 - 1));
            }

            _onBlocked(new BlockedConnection(time, filterId, app, remote, port, proto));
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Failed to decode WFP net event.");
        }
    }

    private static void Check(uint rc, string op)
    {
        if (rc != 0) throw new WfpException(op, rc);
    }

    public void Dispose()
    {
        if (_subscription != IntPtr.Zero) { FwpmNetEventUnsubscribe0(_engine, _subscription); _subscription = IntPtr.Zero; }
        if (_engine != IntPtr.Zero) { FwpmEngineClose0(_engine); _engine = IntPtr.Zero; }
        if (_template != IntPtr.Zero) { Marshal.FreeHGlobal(_template); _template = IntPtr.Zero; }
    }
}
