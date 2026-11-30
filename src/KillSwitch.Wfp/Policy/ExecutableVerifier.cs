using System.Security.Cryptography;
using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;

namespace KillSwitch.Wfp.Policy;

/// <summary>
/// User-mode identity checks performed before any permit is built for an executable.
/// WFP itself matches on the kernel-derived AppId (image path), which cannot be spoofed by
/// another process; this class guards against redirected or replaced files.
/// </summary>
public static class ExecutableVerifier
{
    /// <param name="path">Absolute path to the executable.</param>
    /// <param name="pinnedSha256">Optional expected SHA-256 (hex). Mismatch ⇒ rejected.</param>
    public static VerifiedExecutable Verify(string path, string? pinnedSha256 = null)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
            throw new PolicyValidationException($"Executable path must be absolute: '{path}'.");
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
            throw new PolicyValidationException($"Network/device paths are not allowed: '{path}'.");

        var full = Path.GetFullPath(path);
        if (!full.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new PolicyValidationException($"Not an .exe: '{full}'.");

        var file = new FileInfo(full);
        if (!file.Exists)
            throw new PolicyValidationException($"Executable not found: '{full}'.");

        // Reject symlinks/junctions anywhere on the path: the AppId must reflect the real file.
        if (file.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new PolicyValidationException($"Executable is a reparse point: '{full}'.");
        for (var dir = file.Directory; dir is not null; dir = dir.Parent)
        {
            if (dir.Parent is not null && dir.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new PolicyValidationException($"Path contains a reparse point: '{dir.FullName}'.");
        }

        string sha;
        using (var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read))
            sha = Convert.ToHexString(SHA256.HashData(fs));

        if (pinnedSha256 is not null && !string.Equals(sha, pinnedSha256, StringComparison.OrdinalIgnoreCase))
            throw new PolicyValidationException($"Executable hash mismatch for '{full}'. Expected {pinnedSha256}, got {sha}.");

        return new VerifiedExecutable(full, sha);
    }
}
