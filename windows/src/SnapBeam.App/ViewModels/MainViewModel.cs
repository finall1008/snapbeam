using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI;
using Microsoft.UI.Xaml.Media;
using SnapBeam.App.Services;
using SnapBeam.Core.Models;
using SnapBeam.Core.Sync;
using Windows.UI;

namespace SnapBeam.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    private readonly AppHost _host;

    [ObservableProperty]
    public partial string StatusText { get; set; } = "未初始化空间";

    [ObservableProperty]
    public partial string TrayToolTip { get; set; } = "SnapBeam · 未初始化空间";

    [ObservableProperty]
    public partial SolidColorBrush StatusDotBrush { get; set; } = new(Color.FromArgb(255, 138, 138, 138));

    [ObservableProperty]
    public partial bool AutoSyncClipboard { get; set; } = true;

    [ObservableProperty]
    public partial int PendingApprovalCount { get; set; }

    [ObservableProperty]
    public partial bool HasPendingApprovals { get; set; }

    [ObservableProperty]
    public partial bool IsVaultActive { get; set; }

    [ObservableProperty]
    public partial string? GlobalError { get; set; }

    [ObservableProperty]
    public partial bool HasGlobalError { get; set; }

    public MainViewModel(AppHost host)
    {
        _host = host;
        _host.SyncEngine.StateChanged += OnEngineChanged;
        _host.SyncEngine.DevicesChanged += OnEngineChanged;
        _host.SyncEngine.ErrorOccurred += OnErrorOccurred;
        Refresh();
    }

    private void OnEngineChanged()
    {
        _host.RunOnUiThread(Refresh);
    }

    private void OnErrorOccurred(string message)
    {
        _host.RunOnUiThread(() =>
        {
            GlobalError = message;
            HasGlobalError = !string.IsNullOrWhiteSpace(message);
        });
    }

    public void DismissGlobalError()
    {
        GlobalError = null;
        HasGlobalError = false;
    }

    public void Refresh()
    {
        var engine = _host.SyncEngine;
        var state = engine.StateSnapshot;
        AutoSyncClipboard = state.Config.AutoSyncClipboard;
        IsVaultActive = state.DeviceStatus == DeviceStatuses.Active;

        var pendingCount = state.KnownDevices.Values.Count(d => d.Status == DeviceStatuses.Pending);
        PendingApprovalCount = pendingCount;
        HasPendingApprovals = pendingCount > 0;

        (StatusText, StatusDotBrush) = state.DeviceStatus switch
        {
            DeviceStatuses.Revoked => ("设备已被吊销", new SolidColorBrush(Color.FromArgb(255, 232, 17, 35))),
            DeviceStatuses.Pending => ("等待批准加入", new SolidColorBrush(Color.FromArgb(255, 247, 158, 27))),
            DeviceStatuses.Active => engine.ConnectionState switch
            {
                ConnectionState.Connected => ($"已连接 · Epoch {state.CurrentEpoch}", new SolidColorBrush(Color.FromArgb(255, 16, 185, 129))),
                ConnectionState.Connecting => ($"连接中 · Epoch {state.CurrentEpoch}", new SolidColorBrush(Color.FromArgb(255, 245, 158, 11))),
                _ => ($"离线 · Epoch {state.CurrentEpoch}", new SolidColorBrush(Color.FromArgb(255, 234, 179, 8))),
            },
            _ => ("未初始化空间", new SolidColorBrush(Color.FromArgb(255, 138, 138, 138))),
        };

        TrayToolTip = $"SnapBeam · {StatusText}";
    }

    [RelayCommand]
    public async Task PushCurrentClipboardAsync()
    {
        if (!IsVaultActive) return;

        var content = _host.ClipboardMonitor.ReadCurrentContent(
            respectSuppression: false,
            ignoreSensitiveMarkers: false);
        if (content is null)
        {
            OnErrorOccurred("剪贴板为空或受密码管理器/隐私标记保护");
            return;
        }

        try
        {
            DismissGlobalError();
            if (content.Kind == ClipboardContentKind.Text && !string.IsNullOrEmpty(content.Text))
            {
                await _host.SyncEngine.SendTextAsync(content.Text, route: ItemRoutes.Clipboard);
            }
            else if (content.Kind == ClipboardContentKind.Image && content.RawBytes.Length > 0)
            {
                await _host.SyncEngine.SendImageAsync(content.RawBytes, content.Filename, content.Mime, route: ItemRoutes.Clipboard);
            }
        }
        catch (Exception ex)
        {
            OnErrorOccurred(ex.Message);
        }
    }

    [RelayCommand]
    public async Task SyncNowAsync()
    {
        if (!IsVaultActive) return;
        try
        {
            DismissGlobalError();
            await _host.SyncEngine.RefreshDevicesAsync();
            await _host.SyncEngine.SyncKeyWrapsAsync();
            await _host.SyncEngine.SyncEventsAsync();
        }
        catch (Exception ex)
        {
            OnErrorOccurred(ex.Message);
        }
    }

    [RelayCommand]
    public void ToggleAutoSync()
    {
        var next = !AutoSyncClipboard;
        _host.SyncEngine.UpdateAutoSyncClipboard(next);
    }

    public void Dispose()
    {
        _host.SyncEngine.StateChanged -= OnEngineChanged;
        _host.SyncEngine.DevicesChanged -= OnEngineChanged;
        _host.SyncEngine.ErrorOccurred -= OnErrorOccurred;
    }
}
