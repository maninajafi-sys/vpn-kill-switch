using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;

namespace KillSwitch.Engine;

public enum Severity { Info, Warning, Error, Critical }

public enum SecurityCategory { State, Firewall, Vpn, Dns, Connection, Service }

public sealed record SecurityEvent(long Seq, DateTimeOffset TimeUtc, Severity Severity, SecurityCategory Category, string Message);

/// <summary>
/// Security event journal: in-memory ring (served to the GUI), daily JSONL files, and ILogger.
/// Every state transition and firewall change goes through here.
/// </summary>
public sealed class SecurityLog
{
    private static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };
    private readonly object _gate = new();
    private readonly LinkedList<SecurityEvent> _ring = new();
    private readonly int _capacity;
    private readonly string? _directory;
    private readonly ILogger _logger;
    private readonly TimeProvider _time;
    private long _seq;

    public SecurityLog(ILogger<SecurityLog> logger, string? directory, TimeProvider? time = null, int capacity = 1000)
    {
        _logger = logger;
        _directory = directory;
        _time = time ?? TimeProvider.System;
        _capacity = capacity;
    }

    public long LatestSeq { get { lock (_gate) return _seq; } }

    public void Info(SecurityCategory c, string m) => Record(Severity.Info, c, m);
    public void Warning(SecurityCategory c, string m) => Record(Severity.Warning, c, m);
    public void Error(SecurityCategory c, string m) => Record(Severity.Error, c, m);
    public void Critical(SecurityCategory c, string m) => Record(Severity.Critical, c, m);

    public SecurityEvent Record(Severity severity, SecurityCategory category, string message)
    {
        SecurityEvent ev;
        lock (_gate)
        {
            ev = new SecurityEvent(++_seq, _time.GetUtcNow(), severity, category, message);
            _ring.AddLast(ev);
            while (_ring.Count > _capacity) _ring.RemoveFirst();
            TryAppendFile(ev);
        }
        _logger.Log(severity switch
        {
            Severity.Info => LogLevel.Information,
            Severity.Warning => LogLevel.Warning,
            Severity.Error => LogLevel.Error,
            _ => LogLevel.Critical,
        }, "[{Category}] {Message}", category, message);
        return ev;
    }

    public IReadOnlyList<SecurityEvent> Since(long seq, int max = 500)
    {
        lock (_gate)
            return _ring.Where(e => e.Seq > seq).TakeLast(max).ToList();
    }

    private StreamWriter? _writer;
    private string? _writerFile;
    private readonly List<string> _pending = new();

    /// <summary>
    /// Keeps the day's file open with shared read access (readers and scanners no longer make appends fail),
    /// and keeps lines that could not be written yet so no event is silently dropped.
    /// </summary>
    private void TryAppendFile(SecurityEvent ev)
    {
        if (_directory is null) return;
        _pending.Add(JsonSerializer.Serialize(ev, Json));
        try
        {
            var file = Path.Combine(_directory, $"security-{ev.TimeUtc:yyyyMMdd}.jsonl");
            if (_writer is null || _writerFile != file)
            {
                _writer?.Dispose();
                Directory.CreateDirectory(_directory);
                var fs = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                _writer = new StreamWriter(fs) { AutoFlush = true };
                _writerFile = file;
            }
            foreach (var line in _pending) _writer.WriteLine(line);
            _pending.Clear();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Logging must never break enforcement; retry on the next event.
            _writer?.Dispose();
            _writer = null;
            if (_pending.Count > 5000) _pending.RemoveRange(0, _pending.Count - 5000);
        }
    }
}
