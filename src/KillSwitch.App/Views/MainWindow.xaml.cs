using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using KillSwitch.App.Services;
using KillSwitch.App.ViewModels;
using KillSwitch.Ipc;

namespace KillSwitch.App.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly Action _exitDashboard;
    private readonly Func<Task> _turnOffAndExit;

    public MainWindow(MainViewModel vm, Action exitDashboard, Func<Task> turnOffAndExit)
    {
        InitializeComponent();
        _vm = vm;
        _exitDashboard = exitDashboard;
        _turnOffAndExit = turnOffAndExit;
        DataContext = vm;
        vm.ConfirmOff = message => Ask(message);
        vm.ConfirmGhost = message => Ask(message);
        InputBindings.Add(new KeyBinding(new RelayKey(() => OnSettings(this, new RoutedEventArgs())), Key.OemComma, ModifierKeys.Control));
    }

    private bool Ask(string message) =>
        MessageBox.Show(this, message, "VPN Kill Switch", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;

    /// <summary>Applies the configured close behavior. Closing never changes protection without confirmation.</summary>
    protected override void OnClosing(CancelEventArgs e)
    {
        if (Dispatcher.HasShutdownStarted)
        {
            base.OnClosing(e);
            return;
        }
        e.Cancel = true;

        if (GuiSettings.Load().CloseBehavior == CloseBehavior.MinimizeToTray)
        {
            Hide(); // protection unchanged
            return;
        }
        if (!_vm.ProtectionActive)
        {
            _exitDashboard();
            return;
        }
        _ = _turnOffAndExit(); // asks for confirmation; stays open if OFF is not verified
    }

    private void OnSettings(object sender, RoutedEventArgs e)
    {
        var dlg = new SettingsWindow(new SettingsViewModel(new IpcClient())) { Owner = this };
        dlg.ShowDialog();
    }

    private void OnHide(object sender, RoutedEventArgs e) => Hide();
    private void OnExitDashboard(object sender, RoutedEventArgs e) => _exitDashboard();
    private void OnTurnOffAndExit(object sender, RoutedEventArgs e) => _ = _turnOffAndExit();
    private void OnTopmost(object sender, RoutedEventArgs e) => Topmost = ((MenuItem)sender).IsChecked;
    private void OnLogAll(object sender, RoutedEventArgs e) { _vm.SeverityFilterIndex = 0; _vm.ShowLog = true; }
    private void OnLogWarnings(object sender, RoutedEventArgs e) { _vm.SeverityFilterIndex = 1; _vm.ShowLog = true; }

    private void OnOpenLogs(object sender, RoutedEventArgs e) =>
        Open(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VPNKillSwitch", "logs"));

    private void OnDocs(object sender, RoutedEventArgs e)
    {
        var readme = Path.Combine(AppContext.BaseDirectory, "README.md");
        Open(File.Exists(readme) ? readme : AppContext.BaseDirectory);
    }

    /// <summary>Runs the standalone recovery tool (elevated, own console). Only on explicit user request.</summary>
    private void OnEmergency(object sender, RoutedEventArgs e)
    {
        if (!Ask("Emergency restore:\n\nThis turns the kill switch OFF, stops the service and removes all of its firewall filters, so direct internet access returns.\n\nContinue?"))
            return;
        var tool = Path.Combine(AppContext.BaseDirectory, "KillSwitch.Recovery.exe");
        if (!File.Exists(tool))
        {
            MessageBox.Show(this, $"KillSwitch.Recovery.exe was not found in {AppContext.BaseDirectory}.", "VPN Kill Switch", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), $"/k \"\"{tool}\" purge --yes\"")
            {
                UseShellExecute = true,
                Verb = "runas",
            });
        }
        catch (Win32Exception) { /* UAC cancelled */ }
    }

    private void OnAbout(object sender, RoutedEventArgs e) =>
        MessageBox.Show(this,
            $"VPN Kill Switch  v{AppVersion.Text}\n\nSystem-wide, fail-closed kill switch (Windows Filtering Platform) for any VPN client (v2rayN, WireGuard, OpenVPN and more), " +
            "with Ghost mode for non-IP leaks and public IP monitoring.\n\n" +
            "Emergency: File menu > Tools > Emergency restore, or run KillSwitch.Recovery.exe purge as administrator.\n\n" +
            "Developer: Mani Najafi\n" +
            "Suggestions: mani.najafi@gmail.com",
            "About", MessageBoxButton.OK, MessageBoxImage.Information);

    private static void Open(string path)
    {
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
        catch (Exception ex) when (ex is Win32Exception or FileNotFoundException) { }
    }

    private sealed class RelayKey(Action action) : ICommand
    {
        public event EventHandler? CanExecuteChanged { add { } remove { } }
        public bool CanExecute(object? parameter) => true;
        public void Execute(object? parameter) => action();
    }
}
