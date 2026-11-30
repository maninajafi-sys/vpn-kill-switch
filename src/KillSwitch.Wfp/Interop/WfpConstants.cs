namespace KillSwitch.Wfp.Interop;

internal static class WfpLayers
{
    public static readonly Guid AleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid AleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid AleAuthRecvAcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid AleAuthRecvAcceptV6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");
}

internal static class WfpConditions
{
    public static readonly Guid Flags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    public static readonly Guid IpLocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    public static readonly Guid AleAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    public static readonly Guid IpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid IpRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid IpLocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid IpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    /// <summary>In ALE layers the ICMP type is carried in the local-port field.</summary>
    public static Guid IcmpType => IpLocalPort;
}

internal static class WfpConst
{
    public const uint RPC_C_AUTHN_WINNT = 10;

    public const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;
    public const uint FWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 0x00000001;

    public const uint FWPM_FILTER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWPM_FILTER_FLAG_BOOTTIME = 0x00000002;
    public const uint FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT = 0x00000008;

    public const uint FWP_ACTION_FLAG_TERMINATING = 0x00001000;
    public const uint FWP_ACTION_BLOCK = 0x00000001 | FWP_ACTION_FLAG_TERMINATING;
    public const uint FWP_ACTION_PERMIT = 0x00000002 | FWP_ACTION_FLAG_TERMINATING;

    public const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001;

    public const uint ERROR_SUCCESS = 0;
    public const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    public const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;
    public const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;
    public const uint FWP_E_NOT_FOUND = 0x80320008;
    public const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    public const uint FWP_E_IN_USE = 0x8032000A;
}

internal enum FWP_DATA_TYPE : int
{
    FWP_EMPTY = 0,
    FWP_UINT8 = 1,
    FWP_UINT16 = 2,
    FWP_UINT32 = 3,
    FWP_UINT64 = 4,
    FWP_BYTE_ARRAY16_TYPE = 11,
    FWP_BYTE_BLOB_TYPE = 12,
}

internal enum FWP_MATCH_TYPE : int
{
    FWP_MATCH_EQUAL = 0,
    FWP_MATCH_FLAGS_ALL_SET = 6,
}
