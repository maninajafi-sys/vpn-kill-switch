using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace KillSwitch.Wfp.Model;

public enum FilterAction { Permit, Block }

public enum FilterLifetime
{
    /// <summary>Stored by BFE, survives service crash and reboot. Removed only by explicit OFF/purge.</summary>
    Persistent,
    /// <summary>Enforced by tcpip.sys from boot until BFE starts.</summary>
    BootTime,
    /// <summary>Owned by the service's dynamic session; removed automatically if the service dies.</summary>
    Dynamic,
}

public enum WfpLayer { ConnectV4, ConnectV6, RecvAcceptV4, RecvAcceptV6 }

public enum IpProtocol : byte { Icmp = 1, Tcp = 6, Udp = 17, IcmpV6 = 58 }

public abstract record FilterCondition;
public sealed record LoopbackCondition : FilterCondition;
public sealed record LocalInterfaceCondition(ulong Luid) : FilterCondition;
public sealed record AppIdCondition(string ExecutablePath) : FilterCondition;
public sealed record RemoteAddressCondition(IPAddress Address) : FilterCondition;
public sealed record RemotePortCondition(ushort Port) : FilterCondition;
public sealed record LocalPortCondition(ushort Port) : FilterCondition;
public sealed record ProtocolCondition(IpProtocol Protocol) : FilterCondition;
/// <summary>ICMP type (ALE layers map it onto the local-port field).</summary>
public sealed record IcmpTypeCondition(byte Type) : FilterCondition;

/// <summary>Pure description of one WFP filter. Translated to native structures by the engine.</summary>
public sealed record FilterSpec
{
    public required string Name { get; init; }
    public required WfpLayer Layer { get; init; }
    public required FilterAction Action { get; init; }
    /// <summary>0..15 inside our sublayer; higher wins.</summary>
    public required byte Weight { get; init; }
    public required FilterLifetime Lifetime { get; init; }
    public IReadOnlyList<FilterCondition> Conditions { get; init; } = Array.Empty<FilterCondition>();
    /// <summary>Hard action: lower-priority sublayers cannot override it.</summary>
    public bool ClearActionRight { get; init; }

    /// <summary>Deterministic key so that existence can be verified after every operation.</summary>
    public Guid Key => DeriveKey(Name);

    public static Guid DeriveKey(string name)
    {
        var input = Encoding.UTF8.GetBytes(Core.KillSwitchIds.ProviderKey.ToString("N") + "|" + name);
        var hash = SHA256.HashData(input);
        var bytes = hash.AsSpan(0, 16).ToArray();
        bytes[7] = (byte)((bytes[7] & 0x0F) | 0x50); // version 5 style
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80); // RFC 4122 variant
        return new Guid(bytes);
    }
}
