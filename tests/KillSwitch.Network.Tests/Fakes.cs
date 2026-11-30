using System.Net;
using System.Net.NetworkInformation;

namespace KillSwitch.Network.Tests;

internal static class Fakes
{
    public static NetworkAdapter Adapter(string alias, string description = "", ulong luid = 1, int index = 1,
        OperationalStatus status = OperationalStatus.Up, NetworkInterfaceType type = NetworkInterfaceType.Ethernet,
        params string[] addresses) =>
        new(Guid.NewGuid(), luid, index, index, alias, description, type, status,
            addresses.Select(IPAddress.Parse).ToList(), []);

    public static NetworkAdapter Tun(OperationalStatus status = OperationalStatus.Up) =>
        Adapter("singbox_tun", "sing-box Tunnel", luid: 0x10, index: 50, status: status, type: NetworkInterfaceType.Unknown,
            addresses: "172.18.0.1");

    public static NetworkAdapter Wifi() =>
        Adapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX201", luid: 0x20, index: 12, type: NetworkInterfaceType.Wireless80211,
            addresses: "192.168.1.20");

    public static NetworkAdapter Loopback() =>
        Adapter("Loopback Pseudo-Interface 1", "Software Loopback Interface 1", luid: 0x30, index: 1,
            type: NetworkInterfaceType.Loopback, addresses: "127.0.0.1");

    public static ProbeResult Probe(int ok, int total = 3, int need = 2) =>
        new(Enumerable.Range(0, total).Select(i => new ProbeAttempt(new Uri($"http://p{i}/"), i < ok, null, "")).ToList(), need);
}
