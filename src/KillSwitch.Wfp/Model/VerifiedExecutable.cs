namespace KillSwitch.Wfp.Model;

/// <summary>
/// An executable whose path and content have been verified by <see cref="Policy.ExecutableVerifier"/>.
/// Can only be created by the verifier (or tests), so policy code cannot accept an unchecked path.
/// </summary>
public sealed class VerifiedExecutable
{
    internal VerifiedExecutable(string fullPath, string sha256)
    {
        FullPath = fullPath;
        Sha256 = sha256;
    }

    public string FullPath { get; }
    public string Sha256 { get; }

    public override string ToString() => $"{FullPath} (sha256:{Sha256[..12]}…)";
}
