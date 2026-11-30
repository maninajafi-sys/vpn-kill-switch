namespace KillSwitch.Engine.Vpn;

public enum VpnKind
{
    /// <summary>Proxy cores (xray, sing-box, Clash...). Can route traffic "direct", so only exact server endpoints are permitted.</summary>
    ProxyCore,
    /// <summary>Dedicated tunnel daemons. Their own process only talks to VPN servers; permitted on physical adapters.</summary>
    TunnelApp,
    /// <summary>Windows built-in VPN (RAS/IKEv2/SSTP/L2TP). Handled by the OS; needs manual endpoints.</summary>
    SystemVpn,
}

/// <param name="TrustedProcesses">For TunnelApp: the process names that carry the encrypted tunnel traffic.</param>
public sealed record VpnProduct(string Name, VpnKind Kind, string[] ProcessNames, string[] AdapterMarkers, string[] TrustedProcesses);

/// <summary>Known VPN clients. Detection is by running process and/or adapter; nothing here grants access by itself.</summary>
public static class VpnCatalog
{
    public static readonly IReadOnlyList<VpnProduct> Products =
    [
        new("v2rayN", VpnKind.ProxyCore, ["v2rayN", "xray", "sing-box"], ["singbox_tun", "xray"], []),
        new("Hiddify", VpnKind.ProxyCore, ["Hiddify", "HiddifyNext", "hiddify-cli", "HiddifyCli"], ["hiddify"], []),
        new("NekoBox / Nekoray", VpnKind.ProxyCore, ["nekoray", "nekobox", "nekobox_core", "nekoray_core"], ["nekoray"], []),
        new("Clash / Mihomo", VpnKind.ProxyCore, ["clash-verge", "verge-mihomo", "mihomo", "clash", "clash-meta", "Clash for Windows"], ["clash", "mihomo", "meta"], []),
        new("Outline", VpnKind.ProxyCore, ["Outline", "outline-ss-local", "tun2socks"], ["outline"], []),
        new("Psiphon", VpnKind.ProxyCore, ["psiphon3", "psiphon-tunnel-core"], ["psiphon"], []),
        new("Lantern", VpnKind.ProxyCore, ["lantern"], ["lantern"], []),
        new("WireGuard", VpnKind.TunnelApp, ["wireguard"], ["wireguard"], ["wireguard"]),
        new("OpenVPN", VpnKind.TunnelApp, ["openvpn", "openvpn-gui", "OpenVPNConnect", "ovpnagent"], ["tap-windows", "openvpn"], ["openvpn", "ovpnagent"]),
        new("Cloudflare WARP", VpnKind.TunnelApp, ["warp-svc", "Cloudflare WARP"], ["cloudflare warp"], ["warp-svc"]),
        new("NordVPN", VpnKind.TunnelApp, ["NordVPN", "nordvpn-service", "NordVPN.Service"], ["nordlynx", "nordvpn"], ["nordvpn-service", "NordVPN.Service"]),
        new("Proton VPN", VpnKind.TunnelApp, ["ProtonVPN", "ProtonVPNService", "ProtonVPN.WireGuardService"], ["protonvpn"], ["ProtonVPNService", "ProtonVPN.WireGuardService"]),
        new("Mullvad", VpnKind.TunnelApp, ["mullvad-daemon", "Mullvad VPN"], ["mullvad"], ["mullvad-daemon"]),
        new("ExpressVPN", VpnKind.TunnelApp, ["ExpressVPN", "expressvpnd", "ExpressVPN.AppService"], ["expressvpn"], ["expressvpnd", "ExpressVPN.AppService"]),
        new("Surfshark", VpnKind.TunnelApp, ["Surfshark", "Surfshark.Service"], ["surfshark"], ["Surfshark.Service"]),
        new("Windscribe", VpnKind.TunnelApp, ["Windscribe", "WindscribeService"], ["windscribe"], ["WindscribeService"]),
        new("Cisco Secure Client / AnyConnect", VpnKind.TunnelApp, ["vpnagent", "vpnui", "csc_ui"], ["anyconnect", "cisco"], ["vpnagent"]),
        new("FortiClient", VpnKind.TunnelApp, ["FortiClient", "FortiSSLVPNdaemon", "fortitray"], ["fortinet", "fortissl"], ["FortiSSLVPNdaemon"]),
        new("Windows VPN (IKEv2/SSTP/L2TP)", VpnKind.SystemVpn, ["rasdial"], ["wan miniport", "ras async"], []),
    ];
}
