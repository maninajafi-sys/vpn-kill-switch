using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using KillSwitch.Wfp.Interop;
using KillSwitch.Wfp.Model;
using static KillSwitch.Wfp.Interop.WfpConst;

namespace KillSwitch.Wfp.Engine;

public sealed class WfpNativeEngineFactory(WfpIdentity identity) : IWfpEngineFactory
{
    public WfpNativeEngineFactory() : this(WfpIdentity.Product) { }

    public IWfpEngine OpenStatic() => new WfpNativeEngine(identity, dynamic: false);
    public IWfpEngine OpenDynamic() => new WfpNativeEngine(identity, dynamic: true);
}

/// <summary>Real WFP session via fwpuclnt.dll. Requires administrative rights.</summary>
public sealed class WfpNativeEngine : IWfpEngine
{
    private const uint TransactionTimeoutMs = 30_000;
    private readonly WfpIdentity _id;
    private IntPtr _handle;

    internal WfpNativeEngine(WfpIdentity identity, bool dynamic)
    {
        _id = identity;
        IsDynamicSession = dynamic;
        using var mem = new NativeAllocator();
        var session = new FWPM_SESSION0
        {
            displayData = new FWPM_DISPLAY_DATA0
            {
                name = mem.String(identity.DisplayName + (dynamic ? " (dynamic)" : " (static)")),
            },
            flags = dynamic ? FWPM_SESSION_FLAG_DYNAMIC : 0,
            txnWaitTimeoutInMSec = TransactionTimeoutMs,
        };
        // BFE is reached over local RPC; transient endpoint-mapper errors were observed in the field
        // (0x6D8 EPT_S_CANT_PERFORM_OP). Retry briefly; a persistent failure still surfaces (fail-closed).
        uint rc = 0;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            rc = NativeMethods.FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out _handle);
            if (rc == ERROR_SUCCESS || !IsTransientRpcError(rc)) break;
            Thread.Sleep(100 * (attempt + 1));
        }
        Check(rc, "FwpmEngineOpen0");
    }

    /// <summary>RPC_S_SERVER_UNAVAILABLE, RPC_S_SERVER_TOO_BUSY, RPC_S_CALL_FAILED, EPT_S_CANT_PERFORM_OP, EPT_S_NOT_REGISTERED.</summary>
    internal static bool IsTransientRpcError(uint rc) => rc is 0x6BA or 0x6BB or 0x6BE or 0x6D8 or 0x6D9;

    public bool IsDynamicSession { get; }

    public void BeginTransaction() => Check(NativeMethods.FwpmTransactionBegin0(H, 0), "FwpmTransactionBegin0");
    public void CommitTransaction() => Check(NativeMethods.FwpmTransactionCommit0(H), "FwpmTransactionCommit0");
    public void AbortTransaction() => Check(NativeMethods.FwpmTransactionAbort0(H), "FwpmTransactionAbort0");

    public void EnsureProviderAndSubLayer()
    {
        using var mem = new NativeAllocator();
        var provider = new FWPM_PROVIDER0
        {
            providerKey = _id.ProviderKey,
            displayData = new FWPM_DISPLAY_DATA0
            {
                name = mem.String(_id.DisplayName),
                description = mem.String("Fail-closed kill switch for v2rayN"),
            },
            flags = FWPM_PROVIDER_FLAG_PERSISTENT,
        };
        var rc = NativeMethods.FwpmProviderAdd0(H, ref provider, IntPtr.Zero);
        if (rc != FWP_E_ALREADY_EXISTS) Check(rc, "FwpmProviderAdd0");

        var sub = new FWPM_SUBLAYER0
        {
            subLayerKey = _id.SubLayerKey,
            displayData = new FWPM_DISPLAY_DATA0
            {
                name = mem.String(_id.DisplayName + " sublayer"),
                description = mem.String("Owned exclusively by " + _id.DisplayName),
            },
            flags = FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey = mem.Struct(_id.ProviderKey),
            weight = _id.SubLayerWeight,
        };
        rc = NativeMethods.FwpmSubLayerAdd0(H, ref sub, IntPtr.Zero);
        if (rc != FWP_E_ALREADY_EXISTS) Check(rc, "FwpmSubLayerAdd0");
    }

    public bool ProviderExists()
    {
        var key = _id.ProviderKey;
        var rc = NativeMethods.FwpmProviderGetByKey0(H, ref key, out var p);
        if (rc == ERROR_SUCCESS) { NativeMethods.FwpmFreeMemory0(ref p); return true; }
        if (rc is FWP_E_PROVIDER_NOT_FOUND or FWP_E_NOT_FOUND) return false;
        throw new WfpException("FwpmProviderGetByKey0", rc);
    }

    public bool SubLayerExists()
    {
        var key = _id.SubLayerKey;
        var rc = NativeMethods.FwpmSubLayerGetByKey0(H, ref key, out var p);
        if (rc == ERROR_SUCCESS) { NativeMethods.FwpmFreeMemory0(ref p); return true; }
        if (rc is FWP_E_SUBLAYER_NOT_FOUND or FWP_E_NOT_FOUND) return false;
        throw new WfpException("FwpmSubLayerGetByKey0", rc);
    }

    public bool TryDeleteSubLayer()
    {
        var key = _id.SubLayerKey;
        var rc = NativeMethods.FwpmSubLayerDeleteByKey0(H, ref key);
        if (rc == ERROR_SUCCESS) return true;
        if (rc is FWP_E_SUBLAYER_NOT_FOUND or FWP_E_NOT_FOUND or FWP_E_IN_USE) return false;
        throw new WfpException("FwpmSubLayerDeleteByKey0", rc);
    }

    public bool TryDeleteProvider()
    {
        var key = _id.ProviderKey;
        var rc = NativeMethods.FwpmProviderDeleteByKey0(H, ref key);
        if (rc == ERROR_SUCCESS) return true;
        if (rc is FWP_E_PROVIDER_NOT_FOUND or FWP_E_NOT_FOUND or FWP_E_IN_USE) return false;
        throw new WfpException("FwpmProviderDeleteByKey0", rc);
    }

    public ulong AddFilter(FilterSpec spec)
    {
        if (spec.Lifetime == FilterLifetime.Dynamic && !IsDynamicSession)
            throw new InvalidOperationException($"Dynamic filter '{spec.Name}' requires a dynamic session.");
        if (spec.Lifetime != FilterLifetime.Dynamic && IsDynamicSession)
            throw new InvalidOperationException($"Filter '{spec.Name}' ({spec.Lifetime}) cannot be added from a dynamic session.");

        using var mem = new NativeAllocator();
        var condSize = Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
        var count = spec.Conditions.Count;
        var condArray = count > 0 ? mem.Alloc(condSize * count) : IntPtr.Zero;
        for (var i = 0; i < count; i++)
        {
            var c = BuildCondition(spec.Conditions[i], mem);
            Marshal.StructureToPtr(c, condArray + i * condSize, false);
        }

        uint flags = spec.Lifetime switch
        {
            FilterLifetime.Persistent => FWPM_FILTER_FLAG_PERSISTENT,
            FilterLifetime.BootTime => FWPM_FILTER_FLAG_BOOTTIME,
            _ => 0,
        };
        if (spec.ClearActionRight) flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;

        var filter = new FWPM_FILTER0
        {
            filterKey = spec.Key,
            displayData = new FWPM_DISPLAY_DATA0
            {
                name = mem.String(spec.Name),
                description = mem.String(_id.DisplayName),
            },
            flags = flags,
            providerKey = mem.Struct(_id.ProviderKey),
            layerKey = MapLayer(spec.Layer),
            subLayerKey = _id.SubLayerKey,
            weight = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT8, value = spec.Weight },
            numFilterConditions = (uint)count,
            filterCondition = condArray,
            action = new FWPM_ACTION0 { type = spec.Action == FilterAction.Block ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT },
        };
        Check(NativeMethods.FwpmFilterAdd0(H, ref filter, IntPtr.Zero, out var id), $"FwpmFilterAdd0[{spec.Name}]");
        return id;
    }

    public void DeleteFilter(ulong id)
    {
        var rc = NativeMethods.FwpmFilterDeleteById0(H, id);
        if (rc == FWP_E_FILTER_NOT_FOUND) return; // already gone: desired end state
        Check(rc, $"FwpmFilterDeleteById0[{id}]");
    }

    public IReadOnlyList<OwnedFilter> EnumerateOwnedFilters()
    {
        const uint page = 256;
        var result = new List<OwnedFilter>();
        Check(NativeMethods.FwpmFilterCreateEnumHandle0(H, IntPtr.Zero, out var enumHandle), "FwpmFilterCreateEnumHandle0");
        try
        {
            while (true)
            {
                Check(NativeMethods.FwpmFilterEnum0(H, enumHandle, page, out var entries, out var returned), "FwpmFilterEnum0");
                try
                {
                    for (var i = 0; i < returned; i++)
                    {
                        var ptr = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                        var f = Marshal.PtrToStructure<FWPM_FILTER0>(ptr);
                        var provider = f.providerKey == IntPtr.Zero ? (Guid?)null : Marshal.PtrToStructure<Guid>(f.providerKey);
                        if (!_id.IsOwned(provider, f.subLayerKey))
                            continue;
                        var lifetime = (f.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0 ? FilterLifetime.Persistent
                            : (f.flags & FWPM_FILTER_FLAG_BOOTTIME) != 0 ? FilterLifetime.BootTime
                            : FilterLifetime.Dynamic;
                        var action = f.action.type == FWP_ACTION_BLOCK ? FilterAction.Block : FilterAction.Permit;
                        result.Add(new OwnedFilter(f.filterId, f.filterKey,
                            Marshal.PtrToStringUni(f.displayData.name) ?? "", lifetime, action));
                    }
                }
                finally
                {
                    if (entries != IntPtr.Zero) NativeMethods.FwpmFreeMemory0(ref entries);
                }
                if (returned < page) break;
            }
        }
        finally
        {
            NativeMethods.FwpmFilterDestroyEnumHandle0(H, enumHandle);
        }
        return result;
    }

    public void Dispose()
    {
        // Closing a dynamic session makes BFE delete its dynamic filters.
        // Closing a static session has no effect on persistent filters.
        if (_handle != IntPtr.Zero)
        {
            NativeMethods.FwpmEngineClose0(_handle);
            _handle = IntPtr.Zero;
        }
    }

    private IntPtr H => _handle != IntPtr.Zero ? _handle : throw new ObjectDisposedException(nameof(WfpNativeEngine));

    private static Guid MapLayer(WfpLayer layer) => layer switch
    {
        WfpLayer.ConnectV4 => WfpLayers.AleAuthConnectV4,
        WfpLayer.ConnectV6 => WfpLayers.AleAuthConnectV6,
        WfpLayer.RecvAcceptV4 => WfpLayers.AleAuthRecvAcceptV4,
        WfpLayer.RecvAcceptV6 => WfpLayers.AleAuthRecvAcceptV6,
        _ => throw new ArgumentOutOfRangeException(nameof(layer)),
    };

    private static FWPM_FILTER_CONDITION0 BuildCondition(FilterCondition c, NativeAllocator mem)
    {
        static FWPM_FILTER_CONDITION0 Eq(Guid field, FWP_DATA_TYPE t, ulong v) => new()
        {
            fieldKey = field,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_VALUE0 { type = t, value = v },
        };

        switch (c)
        {
            case LoopbackCondition:
                return new FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpConditions.Flags,
                    matchType = FWP_MATCH_TYPE.FWP_MATCH_FLAGS_ALL_SET,
                    conditionValue = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT32, value = FWP_CONDITION_FLAG_IS_LOOPBACK },
                };
            case LocalInterfaceCondition li:
                return Eq(WfpConditions.IpLocalInterface, FWP_DATA_TYPE.FWP_UINT64, (ulong)mem.Struct(li.Luid));
            case AppIdCondition app:
            {
                Check(NativeMethods.FwpmGetAppIdFromFileName0(app.ExecutablePath, out var blob), "FwpmGetAppIdFromFileName0");
                mem.TrackFwpm(blob);
                return Eq(WfpConditions.AleAppId, FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE, (ulong)blob);
            }
            case RemoteAddressCondition ra when ra.Address.AddressFamily == AddressFamily.InterNetwork:
            {
                var b = ra.Address.GetAddressBytes();
                var hostOrder = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                return Eq(WfpConditions.IpRemoteAddress, FWP_DATA_TYPE.FWP_UINT32, hostOrder);
            }
            case RemoteAddressCondition ra when ra.Address.AddressFamily == AddressFamily.InterNetworkV6:
                return Eq(WfpConditions.IpRemoteAddress, FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE,
                    (ulong)mem.Bytes(ra.Address.GetAddressBytes()));
            case RemotePortCondition rp:
                return Eq(WfpConditions.IpRemotePort, FWP_DATA_TYPE.FWP_UINT16, rp.Port);
            case LocalPortCondition lp:
                return Eq(WfpConditions.IpLocalPort, FWP_DATA_TYPE.FWP_UINT16, lp.Port);
            case IcmpTypeCondition it:
                return Eq(WfpConditions.IcmpType, FWP_DATA_TYPE.FWP_UINT16, it.Type);
            case ProtocolCondition p:
                return Eq(WfpConditions.IpProtocol, FWP_DATA_TYPE.FWP_UINT8, (byte)p.Protocol);
            default:
                throw new NotSupportedException($"Unsupported condition {c}.");
        }
    }

    private static void Check(uint rc, string op)
    {
        if (rc != ERROR_SUCCESS) throw new WfpException(op, rc);
    }
}
