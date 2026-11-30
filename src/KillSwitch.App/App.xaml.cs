using System.Diagnostics;
using System.Threading;
using System.Windows;
using KillSwitch.App.Services;
using KillSwitch.App.ViewModels;
using KillSwitch.App.Views;
using KillSwitch.Ipc;

namespace KillSwitch.App;

public partial class App : Application
{
    private const string InstanceMutexName = @"Local\V2rayNKillSwitch.App";
    private const string ShowEventName = @"Local\V2rayNKillSwitch.App.Show";

    private Mutex? _instanceMutex;
    private EventWaitHandle? _showEvent;
    private TrayIcon? _tray;
    private MainWindow? _window;
    private MainViewModel? _vm;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var ipc = new IpcClient();

        // Elevated helper mode: only edit administrator settings, then exit.
        if (e.Args.Contains("--admin-settings"))
        {
            var dlg = new SettingsWindow(new SettingsViewModel(ipc));
            dlg.ShowDialog();
            Shutdown();
            return;
        }

        _instanceMutex = new Mutex(true, InstanceMutexName, out var first);
        if (!first)
        {
            // Bring the running instance to the front instead of starting a second dashboard.
            try { EventWaitHandle.OpenExisting(ShowEventName).Set(); } catch (WaitHandleCannotBeOpenedException) { }
            Shutdown();
            return;
        }

        _showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName);
        var showThread = new Thread(() =>
        {
            while (_showEvent.WaitOne())
                Dispatcher.Invoke(ShowWindow);
        }) { IsBackground = true, Name = "ShowSignal" };
        showThread.Start();

        _vm = new MainViewModel(ipc);
        _window = new MainWindow(_vm, ExitDashboard, TurnOffAndExitAsync);
        _tray = new TrayIcon(ShowWindow, () => _vm.TurnOnCommand.Execute(null), TurnOffFromTrayAsync,
            () => { ShowWindow(); _vm.ToggleGhostCommand.Execute(null); }, ExitDashboard, TurnOffAndExitAsync);
        _vm.StateChanged += (old, now) => _tray.Notify(old, now);
        _vm.Start();

        var startHidden = e.Args.Contains("--tray") && GuiSettings.Load().StartMinimized;
        if (!startHidden) ShowWindow();
    }

    private void ShowWindow()
    {
        if (_window is null) return;
        _window.Show();
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    private async Task TurnOffFromTrayAsync()
    {
        ShowWindow();
        if (_vm is not null) await _vm.ToggleAsync(false);
    }

    /// <summary>Exits the dashboard only. Protection is unaffected (it lives in the service).</summary>
    public void ExitDashboard()
    {
        _tray?.Dispose();
        _vm?.Dispose();
        Shutdown();
    }

    /// <summary>Turns protection OFF (verified by the service) and exits. Stays open if OFF fails.</summary>
    public async Task TurnOffAndExitAsync()
    {
        if (_vm is null) { ExitDashboard(); return; }
        ShowWindow();
        if (!_vm.ProtectionActive || await _vm.ToggleAsync(false))
        {
            ExitDashboard();
            return;
        }
        if (_vm.CommandError is { } err)
            MessageBox.Show(_window!, $"The kill switch could not be turned off, so the dashboard stays open.\n\n{err}",
                "VPN Kill Switch", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    public static void RelaunchElevatedForSettings()
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!, "--admin-settings") { UseShellExecute = true, Verb = "runas" });
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // User cancelled the UAC prompt.
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        _showEvent?.Dispose();
        _instanceMutex?.Dispose();
        base.OnExit(e);
    }
}
