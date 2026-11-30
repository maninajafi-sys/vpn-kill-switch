using System.Net;

namespace KillSwitch.Core.Model;

public enum TransportProtocol { Tcp, Udp }

public enum CoreKind { Xray, SingBox }

/// <summary>A VPN server endpoint as written in a core configuration (host may be a domain).</summary>
public sealed record ServerEndpoint(string Host, ushort Port, TransportProtocol Protocol, string OutboundTag)
{
    public bool IsIpLiteral => IPAddress.TryParse(Host.Trim('[', ']'), out _);

    public IPAddress? IpOrNull => IPAddress.TryParse(Host.Trim('[', ']'), out var ip) ? ip : null;

    public override string ToString() => $"{Protocol}/{Host}:{Port} [{OutboundTag}]";
}

/// <summary>A resolved endpoint ready to become a WFP permit (after reconciliation).</summary>
public sealed record ResolvedEndpoint(IPAddress Address, ushort Port, TransportProtocol Protocol)
{
    public override string ToString() => $"{Protocol}/{Address}:{Port}";
}
