using System.Diagnostics;
using System.Security.Principal;
using KillSwitch.Core;
using KillSwitch.Core.Intent;
using KillSwitch.Wfp;
using KillSwitch.Wfp.Engine;
using Microsoft.Extensions.Logging;

// Emergency recovery for V2rayN Kill Switch.
// Touches ONLY WFP objects with this product's provider/sublayer GUIDs.
// Never modifies Windows Defender Firewall rules or filters of any other software.

using var loggerFactory = LoggerFactory.Create(b => b.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "HH:mm:ss ";
}).SetMinimumLevel(LogLevel.Information));
var log = loggerFactory.CreateLogger("Recovery");

var command = args.FirstOrDefault()?.ToLowerInvariant() ?? "help";
var yes = args.Any(a => a is "--yes" or "-y");

if (command is "help" or "-h" or "--help" or "/?")
{
    Console.WriteLine("""
        KillSwitch.Recovery — emergency tool (requires Administrator)

          status          Show this product's WFP provider, sublayer and filters.
          purge [--yes]   Set intent to OFF, stop the service, remove all of this
                          product's WFP filters and verify the removal.

        Only objects with these GUIDs are touched:
        """);
    Console.WriteLine($"  Provider: {KillSwitchIds.ProviderKey}");
    Console.WriteLine($"  Sublayer: {KillSwitchIds.SubLayerKey}");
    return 0;
}

if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
{
    Console.Error.WriteLine("""
        Administrator rights are required.
          Right-click KillSwitch.Recovery.exe -> "Run as administrator",
          or run it from a PowerShell window opened with "Run as administrator".
        """);
    return 5;
}

var factory = new WfpNativeEngineFactory();

try
{
    switch (command)
    {
        case "status":
        {
            using var eng = factory.OpenStatic();
            var filters = eng.EnumerateOwnedFilters();
            Console.WriteLine($"Provider present : {eng.ProviderExists()}");
            Console.WriteLine($"Sublayer present : {eng.SubLayerExists()}");
            Console.WriteLine($"Owned filters    : {filters.Count}");
            foreach (var f in filters.OrderBy(f => f.Lifetime).ThenBy(f => f.Name))
                Console.WriteLine($"  [{f.Lifetime,-10}] {f.Action,-6} id={f.Id,-8} {f.Name}");
            try
            {
                var intent = new IntentStore().Load();
                Console.WriteLine($"Intent           : {intent.DesiredProtection} ({intent.Reason}, {intent.ChangedAtUtc:u})");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Intent           : unreadable ({ex.Message})");
            }
            Console.WriteLine(filters.Count == 0
                ? "Direct connectivity is NOT restricted by this product."
                : "Kill switch filters are active. Run 'purge' to remove them.");
            return 0;
        }

        case "purge":
        {
            if (!yes)
            {
                Console.Write("This removes ALL kill switch filters and restores direct connectivity. Type YES to continue: ");
                if (Console.ReadLine()?.Trim() != "YES")
                {
                    Console.WriteLine("Cancelled.");
                    return 1;
                }
            }

            // 1) Record intent first so a restarting service will not re-enable protection.
            new IntentStore().Save(new ProtectionIntent(DesiredProtection.Off, DateTimeOffset.UtcNow,
                Environment.UserName, "EmergencyRecovery"));
            log.LogInformation("Intent set to Off (EmergencyRecovery).");

            // 2) Stop the service if installed (best effort).
            StopService(log);

            // 3) Remove and verify.
            using var eng = factory.OpenStatic();
            var result = FirewallPurger.Purge(eng, log);
            Console.WriteLine($"Removed filters  : {result.RemovedFilters}");
            Console.WriteLine($"Sublayer removed : {result.SubLayerRemoved}");
            Console.WriteLine($"Provider removed : {result.ProviderRemoved}");
            Console.WriteLine($"Verified         : {result.Verified}");
            if (result.Verified)
            {
                Console.WriteLine("""

                    SUCCESS: no kill switch filters remain. Direct connectivity is restored.
                    If a network adapter still shows "No internet", disable and re-enable it once.
                    """);
                return 0;
            }

            Console.WriteLine("\nINCOMPLETE: these filters are still present:");
            foreach (var f in result.RemainingFilters)
                Console.WriteLine($"  [{f.Lifetime}] {f.Name} (id={f.Id})");
            Console.WriteLine("""

                Next steps:
                  1. Reboot Windows, then run 'KillSwitch.Recovery purge' again.
                  2. If it still fails, boot into Safe Mode with Networking and run it there.
                  3. Run 'KillSwitch.Recovery status' and keep the output for diagnosis.
                Direct internet access stays BLOCKED until cleanup succeeds.
                """);
            return 2;
        }

        default:
            Console.Error.WriteLine($"Unknown command '{command}'. Use 'help'.");
            return 1;
    }
}
catch (WfpException ex)
{
    log.LogCritical("WFP failure in {Op}: 0x{Code:X8}", ex.Operation, ex.ErrorCode);
    Console.Error.WriteLine(WfpGuidance(ex.ErrorCode));
    return 3;
}

static string WfpGuidance(uint code) => code switch
{
    // EPT_S_NOT_REGISTERED / RPC_S_SERVER_UNAVAILABLE: BFE is not running.
    0x000006D9 or 0x000006BA => """
        The Base Filtering Engine (BFE) service is not running, so filters cannot be removed now.
          1. In an administrator PowerShell:  Start-Service BFE
          2. Run 'KillSwitch.Recovery purge' again.
          3. If BFE will not start, reboot (or use Safe Mode with Networking) and retry.
        """,
    0x00000005 => "Access denied by WFP. Make sure the tool runs as Administrator, then retry.",
    _ => """
        Unexpected WFP error. Nothing was partially removed (operations are transactional).
          1. Reboot Windows and run 'KillSwitch.Recovery purge' again.
          2. If it still fails, try Safe Mode with Networking.
        """,
};

static void StopService(ILogger log)
{
    try
    {
        var psi = new ProcessStartInfo("sc.exe", $"stop {KillSwitchIds.ServiceName}")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        using var p = Process.Start(psi)!;
        p.WaitForExit(15_000);
        // 1060 = service not installed; 1062 = not started. Both are fine.
        log.LogInformation("sc stop {Service} exited with {Code}.", KillSwitchIds.ServiceName, p.ExitCode);
    }
    catch (Exception ex)
    {
        log.LogWarning(ex, "Could not stop the service; continuing with purge.");
    }
}
