using Microsoft.UI.Dispatching;
using SnapBeam.Core.Storage;
using SnapBeam.Core.Sync;

namespace SnapBeam.App.Services;

public sealed class AppHost : IDisposable
{
    public KeyStore KeyStore { get; }
    public SyncEngine SyncEngine { get; }
    public WindowsClipboardMonitor ClipboardMonitor { get; }
    public DispatcherQueue? UiDispatcher { get; private set; }

    private bool _started;
    private bool _disposed;

    public AppHost()
    {
        KeyStore = new KeyStore();
        SyncEngine = new SyncEngine(KeyStore);
        ClipboardMonitor = new WindowsClipboardMonitor();
        SyncEngine.AttachClipboardService(ClipboardMonitor);
    }

    public void AttachDispatcher(DispatcherQueue dispatcher)
    {
        UiDispatcher = dispatcher;
    }

    public void EnsureStarted()
    {
        if (_started || _disposed) return;
        _started = true;
        ClipboardMonitor.Start();
        SyncEngine.Start();
    }

    public void RunOnUiThread(Action action)
    {
        var dispatcher = UiDispatcher;
        if (dispatcher is null || dispatcher.HasThreadAccess)
        {
            action();
            return;
        }

        dispatcher.TryEnqueue(() => action());
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        SyncEngine.Dispose();
        ClipboardMonitor.Dispose();
    }
}
