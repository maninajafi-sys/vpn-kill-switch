namespace KillSwitch.Core.Intent;

/// <summary>
/// What the service may do on its own at startup. There is deliberately NO value that removes
/// filters: restoring direct connectivity is only possible through an explicit user OFF or
/// manual recovery.
/// </summary>
public enum StartupAction
{
    /// <summary>Nothing is installed and nothing was requested.</summary>
    None,
    /// <summary>Install the persistent baseline (ON).</summary>
    InstallBaseline,
    /// <summary>Keep existing filters; build permits once the tunnel is verified.</summary>
    KeepAndBuildPermits,
    /// <summary>Intent says Off but our filters exist. Keep them, report ERROR, wait for the user.</summary>
    KeepOrphanedAndReportError,
}

public static class StartupPolicy
{
    public static StartupAction Decide(DesiredProtection intent, bool ownedFiltersPresent) => (intent, ownedFiltersPresent) switch
    {
        (DesiredProtection.On, true) => StartupAction.KeepAndBuildPermits,
        (DesiredProtection.On, false) => StartupAction.InstallBaseline,
        (DesiredProtection.Off, true) => StartupAction.KeepOrphanedAndReportError,
        (DesiredProtection.Off, false) => StartupAction.None,
        (_, true) => StartupAction.KeepAndBuildPermits,   // Unknown/invalid: fail-closed
        (_, false) => StartupAction.None,
    };
}
