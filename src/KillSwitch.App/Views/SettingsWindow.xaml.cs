using System.IO;
using System.Windows;
using KillSwitch.App.ViewModels;

namespace KillSwitch.App.Views;

public partial class SettingsWindow : Window
{
    private readonly SettingsViewModel _vm;

    public SettingsWindow(SettingsViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        DataContext = vm;
        Loaded += async (_, _) =>
        {
            await vm.LoadAsync();
            ExitAndDisableRadio.IsChecked = !vm.CloseMinimizesToTray;
            ElevateButton.Visibility = vm.CallerIsAdmin || !vm.ServiceAvailable ? Visibility.Collapsed : Visibility.Visible;
        };
    }

    private async void OnSave(object sender, RoutedEventArgs e)
    {
        if (await _vm.SaveAsync() && _vm.Message is null) DialogResult = true;
    }

    private void OnElevate(object sender, RoutedEventArgs e)
    {
        App.RelaunchElevatedForSettings();
        Close();
    }

    private void OnAddProtectedApp(object sender, RoutedEventArgs e)
    {
        var current = _vm.ProtectedApps.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        var picker = new AppPickerWindow(current) { Owner = this };
        if (picker.ShowDialog() != true) return;
        _vm.ProtectedApps = string.Join(Environment.NewLine, picker.SelectedPaths);
    }
}