namespace KillSwitch.Network;

/// <summary>Raw observations collected at one instant. All fields are facts, not conclusions.</summary>
public sealed record TunnelObservation(
    TunDetection Tun,
    int? BestInterfaceIndexV4,
    bool CoreProcessAlive,
    /// <summary>null = not observable (all configured endpoints are UDP); the probe then carries the proof.</summary>
    bool? CoreHasEstablishedServerConnection,
    ProbeResult? Probe);

public enum TunnelVerdict
{
    /// <summary>All checks passed, including real traffic through the TUN adapter.</summary>
    Verified,
    /// <summary>Some prerequisites are present but traffic was not proven: stay closed and keep checking.</summary>
    Unverified,
    /// <summary>Tunnel clearly down (no adapter / adapter down / core dead).</summary>
    Down,
}

public sealed record TunnelAssessment(TunnelVerdict Verdict, IReadOnlyList<string> Failures)
{
    public bool IsVerified => Verdict == TunnelVerdict.Verified;
}

/// <summary>
/// Requirement 8 as a pure function. An adapter that exists, a core that runs, or a route that
/// points at TUN is never enough on its own: a passing probe through the TUN address is mandatory.
/// </summary>
public static class TunnelHealthEvaluator
{
    public static TunnelAssessment Evaluate(TunnelObservation o)
    {
        var failures = new List<string>();
        var adapter = o.Tun.Adapter;

        if (adapter is null)
        {
            failures.Add($"TUN adapter not identified ({o.Tun.Kind}: {o.Tun.Reason}).");
            return new TunnelAssessment(TunnelVerdict.Down, failures);
        }
        if (!adapter.IsUp)
        {
            failures.Add($"TUN adapter {adapter.Alias} is {adapter.Status}.");
            return new TunnelAssessment(TunnelVerdict.Down, failures);
        }
        if (!o.CoreProcessAlive)
        {
            failures.Add("VPN core process is not running.");
            return new TunnelAssessment(TunnelVerdict.Down, failures);
        }

        if (adapter.FirstIPv4 is null)
            failures.Add("TUN adapter has no IPv4 address.");
        if (o.BestInterfaceIndexV4 is not { } best || best != adapter.IPv4Index)
            failures.Add($"Internet route does not use the TUN adapter (best if {o.BestInterfaceIndexV4?.ToString() ?? "none"}, TUN {adapter.IPv4Index}).");
        if (o.CoreHasEstablishedServerConnection == false)
            failures.Add("Core has no established TCP connection to a configured server.");
        if (o.Probe is null)
            failures.Add("Traffic probe through TUN has not run.");
        else if (!o.Probe.Passed)
            failures.Add($"Traffic probe through TUN failed ({o.Probe.Successes}/{o.Probe.Attempts.Count}, need {o.Probe.RequiredSuccesses}).");

        return new TunnelAssessment(failures.Count == 0 ? TunnelVerdict.Verified : TunnelVerdict.Unverified, failures);
    }
}
