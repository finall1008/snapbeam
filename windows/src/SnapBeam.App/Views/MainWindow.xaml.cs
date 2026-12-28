using System.Runtime.InteropServices;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using SnapBeam.App.Services;
using SnapBeam.App.ViewModels;
using Windows.Graphics;
using WinRT.Interop;

namespace SnapBeam.App.Views;

public sealed partial class MainWindow : Window
{
    private readonly AppHost _host;
    private System.Drawing.Icon? _trayDrawingIcon;
    private bool _isExplicitExit;

    public MainViewModel ViewModel { get; }
    public IRelayCommand ShowWindowCommand { get; }

    public Visibility BoolToVisibility(bool value) =>
        value ? Visibility.Visible : Visibility.Collapsed;

    public MainWindow(AppHost host, bool startMinimized = false)
    {
        _host = host;
        ViewModel = new MainViewModel(host);
        ShowWindowCommand = new RelayCommand(ShowAndActivate);

        InitializeComponent();

        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        ConfigureWindowChromeAndTray();

        AppWindow.Closing += OnAppWindowClosing;

        // Default landing page: Devices unless already active in a vault
        if (_host.SyncEngine.DeviceStatus != SnapBeam.Core.Models.DeviceStatuses.Active)
        {
            NavView.SelectedItem = NavDevices;
            ContentFrame.Navigate(typeof(DevicesPage));
        }
        else
        {
            NavView.SelectedItem = NavSyncStream;
            ContentFrame.Navigate(typeof(SyncStreamPage));
        }

        if (startMinimized)
        {
            AppWindow.Hide();
        }
    }

    private void ConfigureWindowChromeAndTray()
    {
        var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "SnapBeam.ico");
        if (File.Exists(iconPath))
        {
            AppWindow.SetIcon(iconPath);
            _trayDrawingIcon = new System.Drawing.Icon(iconPath);
            TrayIcon.Id = new Guid("8b3f5a12-4c91-4d8e-9a21-6e3f0c8b2101");
            TrayIcon.Icon = _trayDrawingIcon;
            TrayIcon.ForceCreate(enablesEfficiencyMode: false);
            TrayIcon.UpdateIcon(_trayDrawingIcon);
        }

        var pngIconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "SnapBeam.png");
        if (File.Exists(pngIconPath))
        {
            TitleBarIcon.Source = new BitmapImage(new Uri(pngIconPath));
        }

        // Size and center window cleanly on the current display
        var hwnd = WindowNative.GetWindowHandle(this);
        var dpi = GetDpiForWindow(hwnd);
        var scale = dpi > 0 ? dpi / 96.0 : 1.0;
        var targetWidth = (int)Math.Round(980 * scale);
        var targetHeight = (int)Math.Round(720 * scale);
        AppWindow.Resize(new SizeInt32(targetWidth, targetHeight));

        if (AppWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.PreferredMinimumWidth = (int)Math.Round(660 * scale);
            presenter.PreferredMinimumHeight = (int)Math.Round(480 * scale);
        }

        var displayArea = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary);
        if (displayArea is not null)
        {
            var workArea = displayArea.WorkArea;
            var x = workArea.X + Math.Max(0, (workArea.Width - targetWidth) / 2);
            var y = workArea.Y + Math.Max(0, (workArea.Height - targetHeight) / 2);
            AppWindow.Move(new PointInt32(x, y));
        }
    }

    public void ShowAndActivate()
    {
        Activate();
        AppWindow.Show();
        if (AppWindow.Presenter is OverlappedPresenter presenter &&
            presenter.State == OverlappedPresenterState.Minimized)
        {
            presenter.Restore();
        }
        var hwnd = WindowNative.GetWindowHandle(this);
        SetForegroundWindow(hwnd);
    }

    public void HideToTray()
    {
        AppWindow.Hide();
    }

    public void CleanupBeforeExit()
    {
        _isExplicitExit = true;
        try
        {
            TrayIcon.Dispose();
        }
        catch
        {
        }
        _trayDrawingIcon?.Dispose();
        _trayDrawingIcon = null;
        ViewModel.Dispose();
    }

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (!_isExplicitExit && _host.SyncEngine.Config.MinimizeToTrayOnClose)
        {
            args.Cancel = true;
            HideToTray();
            return;
        }

        CleanupBeforeExit();
        _host.Dispose();
    }

    private void OnNavSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItemContainer is not NavigationViewItem item) return;
        var targetType = item.Tag?.ToString() switch
        {
            "sync" => typeof(SyncStreamPage),
            "devices" => typeof(DevicesPage),
            "settings" => typeof(SettingsPage),
            _ => null,
        };

        if (targetType is not null && ContentFrame.CurrentSourcePageType != targetType)
        {
            ContentFrame.Navigate(targetType);
        }
    }

    private void OnGlobalErrorClosed(InfoBar sender, object args)
    {
        ViewModel.DismissGlobalError();
    }

    private void OnTrayOpenClick(object sender, RoutedEventArgs e)
    {
        ShowAndActivate();
    }

    private void OnTrayExitClick(object sender, RoutedEventArgs e)
    {
        _isExplicitExit = true;
        App.CurrentApp.ShutdownApplication();
    }

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);
}
