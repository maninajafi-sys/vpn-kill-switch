using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace KillSwitch.Core.Intent;

public interface IIntentStore
{
    ProtectionIntent Load();
    void Save(ProtectionIntent intent);
}

/// <summary>
/// Persists <see cref="ProtectionIntent"/> atomically under %ProgramData%, writable only by
/// SYSTEM and Administrators.
/// </summary>
public sealed class IntentStore : IIntentStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly string _directory;
    private readonly string _path;
    private readonly bool _applyAcl;

    public IntentStore() : this(KillSwitchIds.DataDirectory, applyAcl: true) { }

    public IntentStore(string directory, bool applyAcl)
    {
        _directory = directory;
        _path = Path.Combine(directory, "intent.json");
        _applyAcl = applyAcl;
    }

    public string FilePath => _path;

    /// <summary>
    /// Never returns Off unless the file explicitly says Off. Missing or corrupt ⇒ Unknown,
    /// which the startup policy treats like On whenever our filters exist (fail-closed).
    /// </summary>
    public ProtectionIntent Load()
    {
        if (!File.Exists(_path))
            return ProtectionIntent.Missing;
        try
        {
            var intent = JsonSerializer.Deserialize<ProtectionIntent>(File.ReadAllText(_path), JsonOptions);
            if (intent is null || !Enum.IsDefined(intent.DesiredProtection))
                return ProtectionIntent.Invalid("empty or unknown value");
            return intent;
        }
        catch (JsonException ex)
        {
            return ProtectionIntent.Invalid(ex.Message);
        }
    }

    public void Save(ProtectionIntent intent)
    {
        EnsureDirectory();
        var tmp = _path + ".tmp";
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(fs, intent, JsonOptions);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, _path, overwrite: true);
    }

    private void EnsureDirectory()
    {
        if (_applyAcl) SecureDirectory.Ensure(_directory);
        else Directory.CreateDirectory(_directory);
    }
}
