namespace KillSwitch.Core;

/// <summary>
/// Fixed identities of every object this product owns. Nothing outside these identities
/// may ever be modified or deleted by any component.
/// </summary>
public static class KillSwitchIds
{
    public static readonly Guid ProviderKey = new("6B1E3C51-9C1F-4E43-9A4D-2F1C7E5A0B01");
    public static readonly Guid SubLayerKey = new("6B1E3C51-9C1F-4E43-9A4D-2F1C7E5A0B02");

    public const ushort SubLayerWeight = 0xFFFF;

    public const string ProductName = "V2rayN Kill Switch";
    public const string ServiceName = "V2rayNKillSwitch";

    public static string DataDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "V2rayNKillSwitch");
}
