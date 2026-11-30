using Microsoft.Extensions.Logging.Abstractions;

namespace KillSwitch.Engine.Tests;

public class SecurityLogTests
{
    [Fact]
    public void Every_event_reaches_the_file_even_while_another_process_reads_it()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ks-log-" + Guid.NewGuid().ToString("N"));
        try
        {
            var log = new SecurityLog(NullLogger<SecurityLog>.Instance, dir);
            log.Info(SecurityCategory.State, "first");
            var file = Directory.GetFiles(dir).Single();

            using (var reader = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                for (var i = 0; i < 20; i++) log.Warning(SecurityCategory.Vpn, $"event {i}");
            }
            log.Info(SecurityCategory.State, "last");

            string[] lines;
            using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sr = new StreamReader(fs))
                lines = sr.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(22, lines.Length);
            Assert.Contains("\"Seq\":22", lines[^1]);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }
}
