using System.Net;
using KillSwitch.Wfp.Model;

namespace KillSwitch.Wfp.Tests;

internal static class TestData
{
    public const ulong TunLuid = 0x0006_0000_0100_0000;
    public const ulong WifiLuid = 0x0047_0000_0200_0000;
    public const ulong EthLuid = 0x0006_0000_0300_0000;

    public static VerifiedExecutable Core => new(@"C:\v2rayN\bin\xray\xray.exe", new string('A', 64));
    public static VerifiedExecutable Service => new(@"C:\Program Files\KS\KillSwitch.Service.exe", new string('B', 64));

    public static DynamicPolicy Policy(params CoreEndpoint[] endpoints) => new()
    {
        TunInterfaceLuid = TunLuid,
        Cores = [new CoreGrant(Core, endpoints.Length > 0 ? endpoints : [new CoreEndpoint(IPAddress.Parse("203.0.113.10"), 443, IpProtocol.Tcp)])],
        PhysicalInterfaceLuids = [WifiLuid],
    };

    public static DynamicPolicy WithEndpoints(this DynamicPolicy p, params CoreEndpoint[] endpoints) =>
        p with { Cores = [new CoreGrant(Core, endpoints)] };
}
