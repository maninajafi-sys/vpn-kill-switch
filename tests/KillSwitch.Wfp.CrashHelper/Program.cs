using System.Net;
using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;

// Usage: CrashHelper <providerGuid> <subLayerGuid>
// Adds one dynamic filter (blocks only TCP to 192.0.2.1 / TEST-NET-1), prints READY, then waits forever.
// The integration test kills this process with TerminateProcess to simulate a service crash.

if (args.Length != 2 || !Guid.TryParse(args[0], out var provider) || !Guid.TryParse(args[1], out var subLayer))
{
    Console.Error.WriteLine("usage: CrashHelper <providerGuid> <subLayerGuid>");
    return 1;
}

var identity = new WfpIdentity(provider, subLayer, 0x1000, "KillSwitch crash helper");
var engine = new WfpNativeEngineFactory(identity).OpenDynamic();
engine.BeginTransaction();
engine.AddFilter(new FilterSpec
{
    Name = "it/crash-helper-dynamic",
    Layer = WfpLayer.ConnectV4,
    Action = FilterAction.Block,
    Weight = 1,
    Lifetime = FilterLifetime.Dynamic,
    Conditions = [new RemoteAddressCondition(IPAddress.Parse("192.0.2.1")), new ProtocolCondition(IpProtocol.Tcp)],
});
engine.CommitTransaction();

Console.WriteLine("READY");
Console.Out.Flush();
Thread.Sleep(Timeout.Infinite);
GC.KeepAlive(engine);
return 0;
