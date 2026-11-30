namespace KillSwitch.Core.Intent;

public enum DesiredProtection
{
    Off = 0,
    On = 1,
    /// <summary>Intent file missing or unreadable. Never interpreted as Off.</summary>
    Unknown = 2,
}

/// <summary>
/// The user's explicit wish. Kept separately from the runtime state so that a crash
/// (state lost) is never confused with an intentional OFF (intent = Off).
/// </summary>
public sealed record ProtectionIntent(
    DesiredProtection DesiredProtection,
    DateTimeOffset ChangedAtUtc,
    string ChangedBy,
    string Reason)
{
    public static ProtectionIntent Missing { get; } =
        new(DesiredProtection.Unknown, DateTimeOffset.MinValue, "none", "No intent recorded");

    public static ProtectionIntent Invalid(string why) =>
        new(DesiredProtection.Unknown, DateTimeOffset.MinValue, "none", "Invalid intent file: " + why);
}
