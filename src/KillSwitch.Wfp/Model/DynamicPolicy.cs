using System.Net;

namespace KillSwitch.Wfp.Model;

/// <summary>One verified VPN server endpoint the core is allowed to reach over a physical adapter.</summary>
public sealed record CoreEndpoint(IPAddress Address, ushort Port, IpProtocol Protocol)
{
    public override string ToString() => $"{Protocol}/{Address}:{Port}";
}

/// <summary>A verified core executable and the exact endpoints it may reach.</summary>
public sealed record CoreGrant(VerifiedExecutable Executable, IReadOnlyList<CoreEndpoint> Endpoints);

/// <summary>The bootstrap resolver the service itself may use to resolve a server domain name.</summary>
public sealed record BootstrapResolver(IPAddress Address, ushort Port = 443);

public enum TunAccess
{
    /// <summary>No traffic through TUN (tunnel down or unknown).</summary>
    None,
    /// <summary>Only the service process may use TUN — to run the traffic probe before the tunnel is trusted.</summary>
    ServiceProbeOnly,
    /// <summary>Tunnel verified: all applications may use TUN.</summary>
    All,
}

/// <summary>All runtime (dynamic) permits. Everything not described here stays blocked.</summary>
public sealed record DynamicPolicy
{
    public ulong? TunInterfaceLuid { get; init; }
    public TunAccess TunAccess { get; init; } = TunAccess.All;

    public IReadOnlyList<CoreGrant> Cores { get; init; } = Array.Empty<CoreGrant>();

    /// <summary>
    /// Dedicated tunnel clients (WireGuard, OpenVPN, commercial VPN daemons) whose own process may use the
    /// physical adapters without endpoint restriction. Never used for proxy cores (they can route "direct").
    /// </summary>
    public IReadOnlyList<VerifiedExecutable> TrustedTunnelApps { get; init; } = Array.Empty<VerifiedExecutable>();
    /// <summary>Permit the Windows DNS client (svchost, port 53) on physical adapters. Used only while the tunnel is not verified.</summary>
    public bool AllowSystemDns { get; init; }

    /// <summary>LUIDs of physical adapters the core may use to reach its endpoints.</summary>
    public IReadOnlyList<ulong> PhysicalInterfaceLuids { get; init; } = Array.Empty<ulong>();

    /// <summary>The service's own executable (required for bootstrap DNS and probe-only TUN access).</summary>
    public VerifiedExecutable? ServiceExecutable { get; init; }
    public BootstrapResolver? Resolver { get; init; }

    public static DynamicPolicy Empty { get; } = new();
}

public sealed record PolicyOptions
{
    public bool EnableBootTimeFilters { get; init; } = true;
    public bool AllowPrivateEndpoints { get; init; }
    public int MaxCoreEndpoints { get; init; } = 32;
    /// <summary>Per-app mode: when non-empty, the baseline blocks only these executables.</summary>
    public IReadOnlyList<string> ProtectedApps { get; init; } = [];
    /// <summary>Live source for <see cref="ProtectedApps"/> (settings can change without a restart while OFF).</summary>
    public Func<IReadOnlyList<string>>? ProtectedAppsProvider { get; init; }
    public IReadOnlyList<string> CurrentProtectedApps => ProtectedAppsProvider?.Invoke() ?? ProtectedApps;
}
