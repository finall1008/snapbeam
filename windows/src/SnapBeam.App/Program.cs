using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.Windows.AppLifecycle;
using SnapBeam.Core.Cli;

namespace SnapBeam.App;

public static class Program
{
    private const uint AttachParentProcess = 0xFFFFFFFF;

    [STAThread]
    public static int Main(string[] args)
    {
        // Headless CLI & --smoke-test mode (parity with macOS SnapBeamApp)
        if (CliRunner.HasCliFlags(args))
        {
            if (!Console.IsOutputRedirected)
            {
                AttachConsole(AttachParentProcess);
            }
            return CliRunner.RunAsync(args).GetAwaiter().GetResult();
        }

        WinRT.ComWrappersSupport.InitializeComWrappers();

        // Enforce single running GUI instance and activate existing window on second launch
        var mainInstance = AppInstance.FindOrRegisterForKey("dev.finall.snapbeam.winui3");
        if (!mainInstance.IsCurrent)
        {
            var activationArgs = AppInstance.GetCurrent().GetActivatedEventArgs();
            mainInstance.RedirectActivationToAsync(activationArgs).AsTask().GetAwaiter().GetResult();
            return 0;
        }

        var startMinimized = args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));

        App? appInstance = null;
        mainInstance.Activated += (_, _) => appInstance?.BringMainWindowToFront();

        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            App.LogDiagnostic($"AppDomain UnhandledException: {e.ExceptionObject}");

        Application.Start(_ =>
        {
            var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
            SynchronizationContext.SetSynchronizationContext(context);
            appInstance = new App(startMinimized);
        });

        return 0;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(uint dwProcessId);
}
