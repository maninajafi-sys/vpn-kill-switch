using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using KillSwitch.Network.Interop;

namespace KillSwitch.Network;

public sealed record NetworkAdapter(
    Guid Id,
    ulong Luid,
    int? IPv4Index,
    int? IPv6Index,
    string Alias,
    string Description,
    NetworkInterfaceType Type,
    OperationalStatus Status,
    IReadOnlyList<IPAddress> Addresses,
    IReadOnlyList<IPAddress> Gateways)
{
    public bool IsUp => Status == OperationalStatus.Up;
    public bool IsLoopback => Type == NetworkInterfaceType.Loopback;
    public IPAddress? FirstIPv4 => Addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
    public IPAddress? FirstGlobalIPv6 => Addresses.FirstOrDefault(a =>
        a.AddressFamily == AddressFamily.InterNetworkV6 && !a.IsIPv6LinkLocal && !a.IsIPv6SiteLocal);

    /// <summary>IfType is stored in bits 48..63 of a NET_LUID.</summary>
    public int IfType => (int)(Luid >> 48);

    public override string ToString() => $"{Alias} [{Description}] luid=0x{Luid:X} {Status}";
}

public interface INetworkInventory
{
    IReadOnlyList<NetworkAdapter> GetAdapters();
}

/// <summary>Enumerates adapters via System.Net.NetworkInformation plus LUID conversion.</summary>
public sealed class NetworkInventory : INetworkInventory
{
    public IReadOnlyList<NetworkAdapter> GetAdapters()
    {
        var list = new List<NetworkAdapter>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!Guid.TryParse(nic.Id, out var guid)) continue;
            if (IpHelper.ConvertInterfaceGuidToLuid(ref guid, out var luid) != IpHelper.NO_ERROR) continue;

            var props = nic.GetIPProperties();
            int? v4 = null, v6 = null;
            try { v4 = props.GetIPv4Properties()?.Index; } catch (NetworkInformationException) { }
            try { v6 = props.GetIPv6Properties()?.Index; } catch (NetworkInformationException) { }

            list.Add(new NetworkAdapter(
                guid, luid, v4, v6, nic.Name, nic.Description, nic.NetworkInterfaceType, nic.OperationalStatus,
                props.UnicastAddresses.Select(u => u.Address).ToList(),
                props.GatewayAddresses.Select(g => g.Address).ToList()));
        }
        return list;
    }
}
