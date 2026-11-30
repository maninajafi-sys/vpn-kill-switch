using System.Diagnostics;
using System.Net;
using System.Security.Principal;
using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;
using Microsoft.Extensions.Logging.Abstractions;

namespace KillSwitch.Wfp.Tests;

/// <summary>Reported as Skipped (not Passed) unless running as Administrator with KILLSWITCH_WFP_IT=1.</summary>
public sealed class WfpIntegrationFactAttribute : FactAttribute
{
    public static bool Enabled =>
        Environment.GetEnvironmentVariable("KILLSWITCH_WFP_IT") == "1" &&
        new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    public WfpIntegrationFactAttribute()
    {
        if (!Enabled)
            Skip = "Real WFP test: run as Administrator with KILLSWITCH_WFP_IT=1.";
    }
}

/// <summary>
/// Real WFP round-trips using SEPARATE test identities. Filters only match TCP to 192.0.2.1
/// (TEST-NET-1), so the machine's connectivity is never affected. The product identity is never used.
/// </summary>
public class NativeEngineIntegrationTests
{
    private static readonly WfpIdentity TestIdentity = new(
        new Guid("6B1E3C51-9C1F-4E43-9A4D-2F1C7E5AFF01"),
        new Guid("6B1E3C51-9C1F-4E43-9A4D-2F1C7E5AFF02"),
        0x1000, "KillSwitch integration test");

    /// <summary>Stands in for "another vendor" in I3.</summary>
    private static readonly WfpIdentity ForeignIdentity = new(
        new Guid("6B1E3C51-9C1F-4E43-9A4D-2F1C7E5AEE01"),
        new Guid("6B1E3C51-9C1F-4E43-9A4D-2F1C7E5AEE02"),
        0x1001, "KillSwitch integration test (foreign)");

    private static FilterSpec Spec(string name, FilterLifetime lifetime) => new()
    {
        Name = "it/" + name,
        Layer = WfpLayer.ConnectV4,
        Action = FilterAction.Block,
        Weight = 1,
        Lifetime = lifetime,
        Conditions = [new RemoteAddressCondition(IPAddress.Parse("192.0.2.1")), new ProtocolCondition(IpProtocol.Tcp)],
    };

    private static void AddPersistent(WfpIdentity id, string name)
    {
        using var eng = new WfpNativeEngineFactory(id).OpenStatic();
        eng.BeginTransaction();
        eng.EnsureProviderAndSubLayer();
        eng.AddFilter(Spec(name, FilterLifetime.Persistent));
        eng.CommitTransaction();
    }

    private static PurgeResult Purge(WfpIdentity id)
    {
        using var eng = new WfpNativeEngineFactory(id).OpenStatic();
        return FirewallPurger.Purge(eng, NullLogger.Instance);
    }

    private static IReadOnlyList<OwnedFilter> Owned(WfpIdentity id)
    {
        using var eng = new WfpNativeEngineFactory(id).OpenStatic();
        return eng.EnumerateOwnedFilters();
    }

    // I1
    [WfpIntegrationFact]
    public void Closing_dynamic_session_keeps_persistent_and_purge_verifies()
    {
        try
        {
            AddPersistent(TestIdentity, "persistent");
            var dyn = new WfpNativeEngineFactory(TestIdentity).OpenDynamic();
            dyn.BeginTransaction();
            dyn.AddFilter(Spec("dynamic", FilterLifetime.Dynamic));
            dyn.CommitTransaction();
            Assert.Contains(Owned(TestIdentity), f => f.Lifetime == FilterLifetime.Dynamic);

            dyn.Dispose();

            var owned = Owned(TestIdentity);
            Assert.DoesNotContain(owned, f => f.Lifetime == FilterLifetime.Dynamic);
            Assert.Contains(owned, f => f.Lifetime == FilterLifetime.Persistent);
        }
        finally
        {
            Assert.True(Purge(TestIdentity).Verified);
        }
    }

    // I2
    [WfpIntegrationFact]
    public void Killing_the_process_that_owns_the_dynamic_session_keeps_persistent_blocks()
    {
        try
        {
            AddPersistent(TestIdentity, "persistent-before-crash");

            // <tests>/KillSwitch.Wfp.Tests/bin/<cfg>/<tfm>/<rid>/ → same layout under the helper project.
            var testProjectDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", ".."));
            var outputSubPath = Path.GetRelativePath(testProjectDir, AppContext.BaseDirectory);
            var helper = Path.GetFullPath(Path.Combine(testProjectDir, "..", "KillSwitch.Wfp.CrashHelper",
                outputSubPath, "KillSwitch.Wfp.CrashHelper.exe"));
            Assert.True(File.Exists(helper), "Crash helper not found at " + helper);

            using var p = Process.Start(new ProcessStartInfo(helper, $"{TestIdentity.ProviderKey} {TestIdentity.SubLayerKey}")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                CreateNoWindow = true,
            })!;
            Assert.Equal("READY", p.StandardOutput.ReadLine());
            Assert.Contains(Owned(TestIdentity), f => f.Lifetime == FilterLifetime.Dynamic);

            p.Kill(); // TerminateProcess: no cleanup code runs in the helper
            p.WaitForExit(10_000);

            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (Owned(TestIdentity).Any(f => f.Lifetime == FilterLifetime.Dynamic) && DateTime.UtcNow < deadline)
                Thread.Sleep(200);

            var owned = Owned(TestIdentity);
            Assert.DoesNotContain(owned, f => f.Lifetime == FilterLifetime.Dynamic);
            Assert.Contains(owned, f => f.Lifetime == FilterLifetime.Persistent && f.Name == "it/persistent-before-crash");
        }
        finally
        {
            Assert.True(Purge(TestIdentity).Verified);
        }
    }

    // I3
    [WfpIntegrationFact]
    public void Purge_never_removes_another_vendors_filters()
    {
        try
        {
            AddPersistent(ForeignIdentity, "foreign");
            AddPersistent(TestIdentity, "ours");

            var result = Purge(TestIdentity);

            Assert.True(result.Verified);
            Assert.Empty(Owned(TestIdentity));
            Assert.Contains(Owned(ForeignIdentity), f => f.Name == "it/foreign");
        }
        finally
        {
            Purge(TestIdentity);
            Assert.True(Purge(ForeignIdentity).Verified);
        }
    }
}
