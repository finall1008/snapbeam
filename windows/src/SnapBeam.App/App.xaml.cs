using Microsoft.UI.Xaml;
using SnapBeam.App.Services;
using SnapBeam.App.Views;

namespace SnapBeam.App;

public partial class App : Application
{
    public static App CurrentApp => (App)Current;
    public AppHost Host { get; }
    public MainWindow? MainWindow { get; private set; }

    private readonly bool _startMinimized;

    public App(bool startMinimized = false)
    {
        _startMinimized = startMinimized;
        UnhandledException += OnAppUnhandledException;
        InitializeComponent();
        Host = new AppHost();
    }

    private void OnAppUnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
    {
        LogDiagnostic($"UnhandledException: {e.Message}\n{e.Exception}");
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        MainWindow = new MainWindow(Host, _startMinimized);
        Host.AttachDispatcher(MainWindow.DispatcherQueue);
        Host.EnsureStarted();

        if (!_startMinimized)
        {
            MainWindow.ShowAndActivate();
        }
        else
        {
            MainWindow.HideToTray();
        }
    }

    internal static void LogDiagnostic(string message)
    {
        try
        {
            var logPath = Path.Combine(SnapBeam.Core.Storage.KeyStore.DefaultDirectoryPath, "last_error.log");
            Directory.CreateDirectory(Path.GetDirectoryName(logPath)!);
            File.AppendAllText(logPath, $"[{DateTimeOffset.Now:O}] {message}\n");
        }
        catch
        {
        }
    }

    public void BringMainWindowToFront()
    {
        Host.RunOnUiThread(() => MainWindow?.ShowAndActivate());
    }

    public void ShutdownApplication()
    {
        Host.Dispose();
        MainWindow?.CleanupBeforeExit();
        Exit();
    }
}
