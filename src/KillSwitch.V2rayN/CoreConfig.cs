using KillSwitch.Core.Model;

namespace KillSwitch.V2rayN;

/// <summary>What was learned from one generated core configuration file.</summary>
public sealed record CoreConfig(
    CoreKind Kind,
    string SourcePath,
    IReadOnlyList<ServerEndpoint> Endpoints,
    IReadOnlyList<string> TunInterfaceNames,
    IReadOnlyList<string> Warnings);
