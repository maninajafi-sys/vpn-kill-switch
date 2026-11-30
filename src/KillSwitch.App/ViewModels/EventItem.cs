using KillSwitch.Ipc;

namespace KillSwitch.App.ViewModels;

public sealed record EventItem(long Seq, DateTime LocalTime, string Severity, string Category, string Message)
{
    public static EventItem From(EventDto e) => new(e.Seq, e.TimeUtc.LocalDateTime, e.Severity, e.Category, e.Message);

    public int SeverityRank => Severity switch { "Critical" => 3, "Error" => 2, "Warning" => 1, _ => 0 };
    public string Time => LocalTime.ToString("yyyy-MM-dd HH:mm:ss");
}
