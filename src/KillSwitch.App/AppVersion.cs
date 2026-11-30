using System.Reflection;

namespace KillSwitch.App;

/// <summary>Product version from Directory.Build.props (e.g. "1.0.0").</summary>
public static class AppVersion
{
    public static string Text { get; } =
        (Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0")
        .Split('+')[0];

    public static string Display => "v" + Text;
}
