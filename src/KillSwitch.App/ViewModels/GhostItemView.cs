namespace KillSwitch.App.ViewModels;

public sealed record GhostItemView(string Description, bool Applied)
{
    public string Mark => Applied ? "" : ""; // Segoe MDL2: CheckMark / Cancel
}

/// <summary>
/// A leak-protection row: Ok=true green check, false red X, null amber warning.
/// Inactive = not applicable right now (needs the Kill Switch): grey dash, no alarm.
/// </summary>
public sealed record LeakRow(string Label, string Text, bool? Ok, bool Inactive = false)
{
    public string Mark => Inactive ? "" : Ok switch { true => "", false => "", _ => "" };
}
