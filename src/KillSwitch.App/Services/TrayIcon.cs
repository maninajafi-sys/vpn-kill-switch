using System.Drawing;
using System.Windows.Forms;

namespace KillSwitch.App.Services;

/// <summary>Notification-area icon. Menu wording makes clear which actions change protection.</summary>
public sealed class TrayIcon : IDisposable
{
    private readonly NotifyIcon _icon;

    public TrayIcon(Action open, Action turnOn, Func<Task> turnOff, Action toggleGhost, Action exitDashboard, Func<Task> turnOffAndExit)
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("Open dashboard", null, (_, _) => open());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Turn kill switch ON", null, (_, _) => turnOn());
        menu.Items.Add("Turn kill switch OFF...", null, async (_, _) => await turnOff());
        menu.Items.Add("Toggle Ghost mode", null, (_, _) => toggleGhost());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit dashboard (protection unchanged)", null, (_, _) => exitDashboard());
        menu.Items.Add("Turn OFF and exit...", null, async (_, _) => await turnOffAndExit());

        _icon = new NotifyIcon
        {
            Icon = LoadAppIcon(),
            Text = "VPN Kill Switch",
            Visible = true,
            ContextMenuStrip = menu,
        };
        _icon.DoubleClick += (_, _) => open();
    }

    private static Icon LoadAppIcon()
    {
        try
        {
            if (Environment.ProcessPath is { } exe && Icon.ExtractAssociatedIcon(exe) is { } icon) return icon;
        }
        catch (Exception ex) when (ex is ArgumentException or System.IO.IOException) { }
        return SystemIcons.Shield;
    }

    public void Notify(string oldState, string newState)
    {
        var (title, text, icon) = newState switch
        {
            "Protected" => ("Protected", "VPN tunnel verified. Direct connections are blocked.", ToolTipIcon.Info),
            "VpnDisconnected" => ("VPN disconnected", "Internet is blocked until the VPN is back.", ToolTipIcon.Warning),
            "Reconnecting" => ("Reconnecting", "Verifying the tunnel; internet stays blocked.", ToolTipIcon.Warning),
            "Error" => ("Kill switch error", "Direct internet stays blocked. Open the dashboard for details.", ToolTipIcon.Error),
            "Disabled" => ("Kill switch OFF", "Traffic is not protected if the VPN drops.", ToolTipIcon.Warning),
            _ => (newState, "", ToolTipIcon.None),
        };
        _icon.Text = $"VPN Kill Switch - {title}";
        if (text.Length > 0) _icon.ShowBalloonTip(4000, title, text, icon);
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
    }
}
