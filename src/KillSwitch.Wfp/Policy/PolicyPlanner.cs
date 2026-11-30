using System.Net;
using System.Net.Sockets;
using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;

namespace KillSwitch.Wfp.Policy;

/// <summary>
/// Translates intent into concrete filters. Pure and deterministic: no Windows calls, fully unit-testable.
/// </summary>
public sealed class PolicyPlanner(PolicyOptions options)
{
    // Weights inside our sublayer (0..15). Higher wins; blocks sit at the bottom.
    internal const byte WeightBlock = 0;
    internal const byte WeightTun = 12;
    internal const byte WeightCore = 13;
    internal const byte WeightLinkLocalInfra = 14;
    internal const byte WeightLoopback = 15;

    private static readonly WfpLayer[] AllLayers =
        [WfpLayer.ConnectV4, WfpLayer.ConnectV6, WfpLayer.RecvAcceptV4, WfpLayer.RecvAcceptV6];

    private static readonly byte[] NdpTypes = [133, 134, 135, 136, 137];

    public PolicyPlanner() : this(new PolicyOptions()) { }

    public PolicyOptions Options => options;

    /// <summary>
    /// Persistent (and optionally boot-time) baseline: block everything except loopback,
    /// DHCP and IPv6 neighbor discovery needed to keep the physical link configured.
    /// </summary>
    public IReadOnlyList<FilterSpec> BuildBaseline()
    {
        var list = new List<FilterSpec>();
        AddBaseline(list, FilterLifetime.Persistent);
        if (options.EnableBootTimeFilters)
            AddBaseline(list, FilterLifetime.BootTime);
        return list;
    }

    private void AddBaseline(List<FilterSpec> list, FilterLifetime lifetime)
    {
        var prefix = lifetime == FilterLifetime.Persistent ? "baseline" : "boot";
        var apps = options.CurrentProtectedApps;

        foreach (var layer in AllLayers)
        {
            list.Add(new FilterSpec
            {
                Name = $"{prefix}/{layer}/permit-loopback",
                Layer = layer, Action = FilterAction.Permit, Weight = WeightLoopback, Lifetime = lifetime,
                Conditions = [new LoopbackCondition()],
            });
            if (apps.Count == 0)
            {
                list.Add(new FilterSpec
                {
                    Name = $"{prefix}/{layer}/block-all",
                    Layer = layer, Action = FilterAction.Block, Weight = WeightBlock, Lifetime = lifetime,
                    ClearActionRight = true,
                });
            }
            else
            {
                // Per-app mode: only the selected executables are blocked; the TUN permit (higher weight) lets them use the tunnel.
                foreach (var app in apps.Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    list.Add(new FilterSpec
                    {
                        Name = $"{prefix}/{layer}/block-app/{app.ToLowerInvariant()}",
                        Layer = layer, Action = FilterAction.Block, Weight = WeightBlock, Lifetime = lifetime,
                        ClearActionRight = true,
                        Conditions = [new AppIdCondition(app)],
                    });
                }
            }
        }

        // DHCPv4: client 68 <-> server 67.
        list.Add(Dhcp(prefix, lifetime, WfpLayer.ConnectV4, local: 68, remote: 67));
        list.Add(Dhcp(prefix, lifetime, WfpLayer.RecvAcceptV4, local: 68, remote: 67));
        // DHCPv6: client 546 <-> server 547.
        list.Add(Dhcp(prefix, lifetime, WfpLayer.ConnectV6, local: 546, remote: 547));
        list.Add(Dhcp(prefix, lifetime, WfpLayer.RecvAcceptV6, local: 546, remote: 547));

        // ICMPv6 neighbor discovery (RS/RA/NS/NA/Redirect) — link-scope by protocol (hop limit 255).
        foreach (var layer in new[] { WfpLayer.ConnectV6, WfpLayer.RecvAcceptV6 })
        foreach (var type in NdpTypes)
        {
            list.Add(new FilterSpec
            {
                Name = $"{prefix}/{layer}/permit-ndp-{type}",
                Layer = layer, Action = FilterAction.Permit, Weight = WeightLinkLocalInfra, Lifetime = lifetime,
                Conditions = [new ProtocolCondition(IpProtocol.IcmpV6), new IcmpTypeCondition(type)],
            });
        }
    }

    private static FilterSpec Dhcp(string prefix, FilterLifetime lifetime, WfpLayer layer, ushort local, ushort remote) => new()
    {
        Name = $"{prefix}/{layer}/permit-dhcp",
        Layer = layer, Action = FilterAction.Permit, Weight = WeightLinkLocalInfra, Lifetime = lifetime,
        Conditions = [new ProtocolCondition(IpProtocol.Udp), new LocalPortCondition(local), new RemotePortCondition(remote)],
    };

    /// <summary>Runtime permits. Throws <see cref="PolicyValidationException"/> on anything that could widen access.</summary>
    public IReadOnlyList<FilterSpec> BuildDynamic(DynamicPolicy policy)
    {
        Validate(policy);
        var list = new List<FilterSpec>();

        if (policy.TunInterfaceLuid is { } tun && policy.TunAccess != TunAccess.None)
        {
            if (policy.TunAccess == TunAccess.All)
            {
                foreach (var layer in AllLayers)
                {
                    list.Add(new FilterSpec
                    {
                        Name = $"dynamic/{layer}/permit-tun/{tun}",
                        Layer = layer, Action = FilterAction.Permit, Weight = WeightTun, Lifetime = FilterLifetime.Dynamic,
                        Conditions = [new LocalInterfaceCondition(tun)],
                    });
                }
            }
            else
            {
                // Probe-only: the service may test the tunnel before anyone else is allowed to use it.
                foreach (var layer in new[] { WfpLayer.ConnectV4, WfpLayer.ConnectV6 })
                {
                    list.Add(new FilterSpec
                    {
                        Name = $"dynamic/{layer}/permit-tun-probe/{tun}",
                        Layer = layer, Action = FilterAction.Permit, Weight = WeightTun, Lifetime = FilterLifetime.Dynamic,
                        Conditions = [new AppIdCondition(policy.ServiceExecutable!.FullPath), new LocalInterfaceCondition(tun)],
                    });
                }
                // The VPN client may route its own DNS/reconnect traffic through its TUN; blocking it there
                // deadlocks the tunnel (probe can never succeed). Only the VPN executables, never other apps.
                var vpnApps = policy.Cores.Select(c => c.Executable.FullPath)
                    .Concat(policy.TrustedTunnelApps.Select(a => a.FullPath))
                    .Distinct(StringComparer.OrdinalIgnoreCase);
                foreach (var app in vpnApps)
                foreach (var layer in new[] { WfpLayer.ConnectV4, WfpLayer.ConnectV6 })
                {
                    list.Add(new FilterSpec
                    {
                        Name = $"dynamic/{layer}/permit-tun-vpnapp/{Path.GetFileName(app)}/{tun}",
                        Layer = layer, Action = FilterAction.Permit, Weight = WeightTun, Lifetime = FilterLifetime.Dynamic,
                        Conditions = [new AppIdCondition(app), new LocalInterfaceCondition(tun)],
                    });
                }
            }
        }

        foreach (var grant in policy.Cores)
        {
            var core = grant.Executable;
            foreach (var ep in grant.Endpoints.Distinct())
            foreach (var luid in policy.PhysicalInterfaceLuids.Distinct())
            {
                var layer = ep.Address.AddressFamily == AddressFamily.InterNetwork ? WfpLayer.ConnectV4 : WfpLayer.ConnectV6;
                list.Add(new FilterSpec
                {
                    Name = $"dynamic/{layer}/permit-core/{Path.GetFileName(core.FullPath)}/{ep}/if{luid}",
                    Layer = layer, Action = FilterAction.Permit, Weight = WeightCore, Lifetime = FilterLifetime.Dynamic,
                    Conditions =
                    [
                        new AppIdCondition(core.FullPath),
                        new RemoteAddressCondition(ep.Address),
                        new RemotePortCondition(ep.Port),
                        new ProtocolCondition(ep.Protocol),
                        new LocalInterfaceCondition(luid),
                    ],
                });
            }
        }

        foreach (var app in policy.TrustedTunnelApps.DistinctBy(a => a.FullPath, StringComparer.OrdinalIgnoreCase))
        foreach (var luid in policy.PhysicalInterfaceLuids.Distinct())
        foreach (var layer in new[] { WfpLayer.ConnectV4, WfpLayer.ConnectV6 })
        {
            list.Add(new FilterSpec
            {
                Name = $"dynamic/{layer}/permit-tunnel-app/{Path.GetFileName(app.FullPath)}/if{luid}",
                Layer = layer, Action = FilterAction.Permit, Weight = WeightCore, Lifetime = FilterLifetime.Dynamic,
                Conditions = [new AppIdCondition(app.FullPath), new LocalInterfaceCondition(luid)],
            });
        }

        if (policy.AllowSystemDns && policy.PhysicalInterfaceLuids.Count > 0)
        {
            var svchost = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "svchost.exe");
            foreach (var luid in policy.PhysicalInterfaceLuids.Distinct())
            foreach (var layer in new[] { WfpLayer.ConnectV4, WfpLayer.ConnectV6 })
            foreach (var proto in new[] { IpProtocol.Udp, IpProtocol.Tcp })
            {
                list.Add(new FilterSpec
                {
                    Name = $"dynamic/{layer}/permit-system-dns/{proto}/if{luid}",
                    Layer = layer, Action = FilterAction.Permit, Weight = WeightCore, Lifetime = FilterLifetime.Dynamic,
                    Conditions = [new AppIdCondition(svchost), new RemotePortCondition(53), new ProtocolCondition(proto), new LocalInterfaceCondition(luid)],
                });
            }
        }

        if (policy.Resolver is { } resolver && policy.ServiceExecutable is { } svc)
        {
            var layer = resolver.Address.AddressFamily == AddressFamily.InterNetwork ? WfpLayer.ConnectV4 : WfpLayer.ConnectV6;
            foreach (var luid in policy.PhysicalInterfaceLuids.Distinct())
            {
                list.Add(new FilterSpec
                {
                    Name = $"dynamic/{layer}/permit-bootstrap/{resolver.Address}:{resolver.Port}/if{luid}",
                    Layer = layer, Action = FilterAction.Permit, Weight = WeightCore, Lifetime = FilterLifetime.Dynamic,
                    Conditions =
                    [
                        new AppIdCondition(svc.FullPath),
                        new RemoteAddressCondition(resolver.Address),
                        new RemotePortCondition(resolver.Port),
                        new ProtocolCondition(IpProtocol.Tcp),
                        new LocalInterfaceCondition(luid),
                    ],
                });
            }
        }

        return list;
    }

    private void Validate(DynamicPolicy p)
    {
        if (p.TunInterfaceLuid is 0)
            throw new PolicyValidationException("TUN LUID must not be zero.");
        if (p.PhysicalInterfaceLuids.Any(l => l == 0))
            throw new PolicyValidationException("Physical LUID must not be zero.");
        if (p.TunInterfaceLuid is { } tun && p.PhysicalInterfaceLuids.Contains(tun))
            throw new PolicyValidationException("TUN interface cannot also be treated as a physical interface.");

        if (p.TunInterfaceLuid is not null && p.TunAccess == TunAccess.ServiceProbeOnly && p.ServiceExecutable is null)
            throw new PolicyValidationException("Probe-only TUN access requires the verified service executable.");

        if (p.TrustedTunnelApps.Count > 0 && p.PhysicalInterfaceLuids.Count == 0)
            throw new PolicyValidationException("Trusted tunnel apps require a physical interface restriction.");
        if (p.TrustedTunnelApps.Any(a => a is null))
            throw new PolicyValidationException("Trusted tunnel app must be a verified executable.");

        var allEndpoints = p.Cores.SelectMany(c => c.Endpoints).ToList();
        if (p.Cores.Any(c => c.Executable is null))
            throw new PolicyValidationException("Core endpoints given without a verified core executable.");
        if (allEndpoints.Count > 0)
        {
            if (p.PhysicalInterfaceLuids.Count == 0)
                throw new PolicyValidationException("Core endpoints given without a physical interface restriction.");
            if (allEndpoints.Count > options.MaxCoreEndpoints)
                throw new PolicyValidationException($"Too many core endpoints ({allEndpoints.Count} > {options.MaxCoreEndpoints}).");
            foreach (var ep in allEndpoints)
            {
                if (ep.Port == 0)
                    throw new PolicyValidationException($"Endpoint {ep}: port 0 is not allowed.");
                if (ep.Protocol is not (IpProtocol.Tcp or IpProtocol.Udp))
                    throw new PolicyValidationException($"Endpoint {ep}: only TCP/UDP are allowed.");
                ValidateRemoteAddress(ep.Address, $"Endpoint {ep}");
            }
        }
        // A core without endpoints simply gets no permit (fail-closed).

        if (p.Resolver is { } r)
        {
            if (p.ServiceExecutable is null)
                throw new PolicyValidationException("Bootstrap resolver requires the verified service executable.");
            if (p.PhysicalInterfaceLuids.Count == 0)
                throw new PolicyValidationException("Bootstrap resolver requires a physical interface restriction.");
            if (r.Port is not (443 or 853))
                throw new PolicyValidationException("Bootstrap resolver must use DoH (443) or DoT (853).");
            ValidateRemoteAddress(r.Address, "Bootstrap resolver");
        }
    }

    /// <summary>Same rules as policy validation, for filtering individual endpoints before building a policy.</summary>
    public bool TryValidateEndpoint(CoreEndpoint ep, out string? reason)
    {
        try
        {
            if (ep.Port == 0) throw new PolicyValidationException($"Endpoint {ep}: port 0 is not allowed.");
            if (ep.Protocol is not (IpProtocol.Tcp or IpProtocol.Udp)) throw new PolicyValidationException($"Endpoint {ep}: only TCP/UDP.");
            ValidateRemoteAddress(ep.Address, $"Endpoint {ep}");
            reason = null;
            return true;
        }
        catch (PolicyValidationException ex)
        {
            reason = ex.Message;
            return false;
        }
    }

    private void ValidateRemoteAddress(IPAddress a, string what)
    {
        if (a.IsIPv4MappedToIPv6)
            a = a.MapToIPv4();
        if (IPAddress.Any.Equals(a) || IPAddress.IPv6Any.Equals(a) || IPAddress.IsLoopback(a))
            throw new PolicyValidationException($"{what}: unspecified/loopback address is not allowed.");

        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            if (b[0] >= 224) // multicast 224/4, reserved 240/4, broadcast
                throw new PolicyValidationException($"{what}: multicast/reserved/broadcast address is not allowed.");
            if (b[0] == 169 && b[1] == 254)
                throw new PolicyValidationException($"{what}: link-local address is not allowed.");
            if (b[0] == 0)
                throw new PolicyValidationException($"{what}: 0.0.0.0/8 is not allowed.");
            var isPrivate = b[0] == 10 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168);
            if (isPrivate && !options.AllowPrivateEndpoints)
                throw new PolicyValidationException($"{what}: private address requires AllowPrivateEndpoints.");
        }
        else
        {
            if (a.IsIPv6Multicast || a.IsIPv6LinkLocal || a.IsIPv6SiteLocal)
                throw new PolicyValidationException($"{what}: multicast/link-local IPv6 address is not allowed.");
            var b = a.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC && !options.AllowPrivateEndpoints)
                throw new PolicyValidationException($"{what}: unique-local IPv6 requires AllowPrivateEndpoints.");
        }
    }
}
