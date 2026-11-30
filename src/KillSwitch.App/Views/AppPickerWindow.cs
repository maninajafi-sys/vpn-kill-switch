using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.ComponentModel;

namespace KillSwitch.App.Views;

/// <summary>One installed or running app the user can tick.</summary>
public sealed class AppChoice : INotifyPropertyChanged
{
    private bool _selected;
    public required string Name { get; init; }
    public required string Path { get; init; }
    public required bool Running { get; init; }
    public ImageSource? Icon { get; init; }
    public bool Selected { get => _selected; set { _selected = value; PropertyChanged?.Invoke(this, new(nameof(Selected))); } }
    public string Subtitle => Running ? $"Running  ·  {Path}" : Path;
    public event PropertyChangedEventHandler? PropertyChanged;
}

/// <summary>Lists running apps and Start-menu apps; the user ticks one or more.</summary>
public sealed class AppPickerWindow : Window
{
    private readonly ObservableCollection<AppChoice> _items = new();
    private readonly ICollectionView _view;
    private readonly TextBox _search = new() { Margin = new Thickness(0, 0, 0, 8), Padding = new Thickness(6, 4, 6, 4) };

    public IReadOnlyList<string> SelectedPaths { get; private set; } = [];

    public AppPickerWindow(IEnumerable<string> alreadySelected)
    {
        Title = "Choose apps to protect";
        Width = 640; Height = 600;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        var pre = new HashSet<string>(alreadySelected, StringComparer.OrdinalIgnoreCase);
        var discovered = Discover();
        // Keep already-protected apps visible even if not running / not in the Start menu.
        foreach (var path in pre.Where(p => !discovered.Any(d => d.Path.Equals(p, StringComparison.OrdinalIgnoreCase))))
            discovered.Insert(0, Make(path, false));
        foreach (var a in discovered) { a.Selected = pre.Contains(a.Path); _items.Add(a); }
        _view = CollectionViewSource.GetDefaultView(_items);
        _view.Filter = o => o is AppChoice a && (string.IsNullOrWhiteSpace(_search.Text) ||
            a.Name.Contains(_search.Text, StringComparison.OrdinalIgnoreCase) || a.Path.Contains(_search.Text, StringComparison.OrdinalIgnoreCase));
        _search.TextChanged += (_, _) => _view.Refresh();

        var list = new ListBox { ItemsSource = _view, BorderThickness = new Thickness(0) };
        list.ItemTemplate = BuildTemplate();
        ScrollViewer.SetHorizontalScrollBarVisibility(list, ScrollBarVisibility.Disabled);

        var ok = new Button { Content = "Add selected", IsDefault = true, Padding = new Thickness(14, 4, 14, 4), Margin = new Thickness(6, 0, 0, 0) };
        ok.Click += (_, _) => { SelectedPaths = _items.Where(i => i.Selected).Select(i => i.Path).ToList(); DialogResult = true; };
        var cancel = new Button { Content = "Cancel", IsCancel = true, Padding = new Thickness(14, 4, 14, 4), Margin = new Thickness(6, 0, 0, 0) };
        var browse = new Button { Content = "Browse...", Padding = new Thickness(14, 4, 14, 4) };
        browse.Click += (_, _) =>
        {
            var dlg = new Microsoft.Win32.OpenFileDialog { Filter = "Applications (*.exe)|*.exe" };
            if (dlg.ShowDialog(this) != true) return;
            var existing = _items.FirstOrDefault(i => i.Path.Equals(dlg.FileName, StringComparison.OrdinalIgnoreCase));
            if (existing is null) { existing = Make(dlg.FileName, false); _items.Insert(0, existing); }
            existing.Selected = true;
        };

        var buttons = new DockPanel { Margin = new Thickness(0, 10, 0, 0), LastChildFill = false };
        DockPanel.SetDock(browse, Dock.Left); buttons.Children.Add(browse);
        var right = new StackPanel { Orientation = Orientation.Horizontal };
        right.Children.Add(cancel); right.Children.Add(ok);
        DockPanel.SetDock(right, Dock.Right); buttons.Children.Add(right);

        var hint = new TextBlock { Text = "Search, then tick one or more apps. Running apps are listed first.", Foreground = Brushes.Gray, Margin = new Thickness(0, 0, 0, 6) };
        var root = new DockPanel { Margin = new Thickness(14) };
        DockPanel.SetDock(hint, Dock.Top); root.Children.Add(hint);
        DockPanel.SetDock(_search, Dock.Top); root.Children.Add(_search);
        DockPanel.SetDock(buttons, Dock.Bottom); root.Children.Add(buttons);
        root.Children.Add(list);
        Content = root;
        Loaded += (_, _) => _search.Focus();
    }

    private static DataTemplate BuildTemplate()
    {
        var grid = new FrameworkElementFactory(typeof(DockPanel));
        grid.SetValue(MarginProperty, new Thickness(2, 3, 2, 3));
        var cb = new FrameworkElementFactory(typeof(CheckBox));
        cb.SetBinding(System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty, new Binding(nameof(AppChoice.Selected)) { Mode = BindingMode.TwoWay });
        cb.SetValue(VerticalAlignmentProperty, VerticalAlignment.Center);
        cb.SetValue(DockPanel.DockProperty, Dock.Left);
        grid.AppendChild(cb);
        var img = new FrameworkElementFactory(typeof(Image));
        img.SetBinding(Image.SourceProperty, new Binding(nameof(AppChoice.Icon)));
        img.SetValue(WidthProperty, 24.0); img.SetValue(HeightProperty, 24.0);
        img.SetValue(MarginProperty, new Thickness(8, 0, 8, 0));
        img.SetValue(DockPanel.DockProperty, Dock.Left);
        grid.AppendChild(img);
        var stack = new FrameworkElementFactory(typeof(StackPanel));
        var name = new FrameworkElementFactory(typeof(TextBlock));
        name.SetBinding(TextBlock.TextProperty, new Binding(nameof(AppChoice.Name)));
        name.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
        stack.AppendChild(name);
        var sub = new FrameworkElementFactory(typeof(TextBlock));
        sub.SetBinding(TextBlock.TextProperty, new Binding(nameof(AppChoice.Subtitle)));
        sub.SetValue(TextBlock.ForegroundProperty, Brushes.Gray);
        sub.SetValue(TextBlock.FontSizeProperty, 11.0);
        sub.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
        stack.AppendChild(sub);
        grid.AppendChild(stack);
        return new DataTemplate { VisualTree = grid };
    }

    private static readonly string[] Skip = ["\\Windows\\", "KillSwitch.", "unins", "setup", "update", "crashpad", "helper"];

    private static List<AppChoice> Discover()
    {
        var found = new Dictionary<string, AppChoice>(StringComparer.OrdinalIgnoreCase);
        // Running apps with a window first.
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.MainWindowHandle == IntPtr.Zero) continue;
                var path = p.MainModule?.FileName;
                if (path is null || !Keep(path)) continue;
                found.TryAdd(path, Make(path, true));
            }
            catch { /* access denied (elevated/system process) */ }
            finally { p.Dispose(); }
        }
        // Start menu shortcuts (all users + current user).
        foreach (var dir in new[] { Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu), Environment.GetFolderPath(Environment.SpecialFolder.StartMenu) })
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var lnk in SafeEnum(dir, "*.lnk"))
            {
                var target = ResolveShortcut(lnk);
                if (target is null || !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !File.Exists(target) || !Keep(target)) continue;
                found.TryAdd(target, Make(target, false, System.IO.Path.GetFileNameWithoutExtension(lnk)));
            }
        }
        return found.Values.OrderByDescending(a => a.Running).ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    private static bool Keep(string path) => !Skip.Any(s => path.Contains(s, StringComparison.OrdinalIgnoreCase));

    private static IEnumerable<string> SafeEnum(string dir, string pattern)
    {
        try { return Directory.EnumerateFiles(dir, pattern, SearchOption.AllDirectories).ToList(); }
        catch { return []; }
    }

    private static AppChoice Make(string path, bool running, string? name = null)
    {
        string display = name ?? path;
        if (name is null)
        {
            try { display = FileVersionInfo.GetVersionInfo(path).FileDescription is { Length: > 0 } d ? d : System.IO.Path.GetFileNameWithoutExtension(path); }
            catch { display = System.IO.Path.GetFileNameWithoutExtension(path); }
        }
        return new AppChoice { Name = display, Path = path, Running = running, Icon = LoadIcon(path) };
    }

    private static ImageSource? LoadIcon(string path)
    {
        try
        {
            using var icon = System.Drawing.Icon.ExtractAssociatedIcon(path);
            if (icon is null) return null;
            var src = System.Windows.Interop.Imaging.CreateBitmapSourceFromHIcon(icon.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            src.Freeze();
            return src;
        }
        catch { return null; }
    }

    private static string? ResolveShortcut(string lnk)
    {
        try
        {
            var type = Type.GetTypeFromProgID("WScript.Shell");
            if (type is null) return null;
            dynamic shell = Activator.CreateInstance(type)!;
            dynamic sc = shell.CreateShortcut(lnk);
            string target = sc.TargetPath;
            return string.IsNullOrWhiteSpace(target) ? null : target;
        }
        catch { return null; }
    }
}
