using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SnapBeam.App.Services;
using SnapBeam.Core.Models;
using SnapBeam.Core.Network;

namespace SnapBeam.App.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject, IDisposable
{
    private readonly AppHost _host;
    private bool _suppressUpdates;

    [ObservableProperty] public partial string ServerUrl { get; set; } = string.Empty;
    [ObservableProperty] public partial bool IsCheckingHealth { get; set; }
    [ObservableProperty] public partial string? HealthResultText { get; set; }
    [ObservableProperty] public partial bool HealthSucceeded { get; set; }
    [ObservableProperty] public partial bool HasHealthResult { get; set; }

    [ObservableProperty] public partial bool AutoSyncClipboard { get; set; } = true;
    [ObservableProperty] public partial bool AutoWriteIncomingImages { get; set; } = true;
    [ObservableProperty] public partial double DefaultTtlHours { get; set; } = 24;

    [ObservableProperty] public partial bool RunAtStartup { get; set; }
    [ObservableProperty] public partial bool MinimizeToTrayOnClose { get; set; } = true;
    [ObservableProperty] public partial string InboxDirectoryPath { get; set; } = string.Empty;

    [ObservableProperty] public partial string DeviceName { get; set; } = string.Empty;
    [ObservableProperty] public partial string DeviceId { get; set; } = string.Empty;
    [ObservableProperty] public partial int PlatformSelectedIndex { get; set; }
    [ObservableProperty] public partial bool CanChangePlatform { get; set; } = true;
    [ObservableProperty] public partial string VaultIdDisplay { get; set; } = "未初始化";
    [ObservableProperty] public partial string EpochDisplay { get; set; } = "Epoch 0";
    [ObservableProperty] public partial string DeviceStatusDisplay { get; set; } = "未加入";
    [ObservableProperty] public partial string SignPubB64 { get; set; } = string.Empty;
    [ObservableProperty] public partial string KxPubB64 { get; set; } = string.Empty;

    [ObservableProperty] public partial string? NoticeMessage { get; set; }
    [ObservableProperty] public partial bool HasNotice { get; set; }

    public SettingsViewModel(AppHost host)
    {
        _host = host;
        _host.SyncEngine.StateChanged += OnEngineChanged;
        Refresh();
    }

    private void OnEngineChanged()
    {
        _host.RunOnUiThread(Refresh);
    }

    public void Refresh()
    {
        _suppressUpdates = true;
        try
        {
            var st = _host.SyncEngine.StateSnapshot;
            ServerUrl = st.Config.ServerUrl;
            AutoSyncClipboard = st.Config.AutoSyncClipboard;
            AutoWriteIncomingImages = st.Config.AutoWriteIncomingImages;
            DefaultTtlHours = st.Config.DefaultTtlHours;
            MinimizeToTrayOnClose = st.Config.MinimizeToTrayOnClose;
            RunAtStartup = StartupService.IsEnabled();
            InboxDirectoryPath = _host.KeyStore.InboxDirectoryPath;

            DeviceName = st.Identity.Name;
            DeviceId = st.Identity.DeviceId;
            CanChangePlatform = string.IsNullOrWhiteSpace(st.VaultId);
            PlatformSelectedIndex = st.Identity.Platform == DevicePlatforms.Cli ? 1 : 0;
            VaultIdDisplay = string.IsNullOrWhiteSpace(st.VaultId) ? "未初始化" : st.VaultId;
            EpochDisplay = $"Epoch {st.CurrentEpoch}";
            DeviceStatusDisplay = st.DeviceStatus switch
            {
                DeviceStatuses.Active => "活跃 (active)",
                DeviceStatuses.Pending => "待审批 (pending)",
                DeviceStatuses.Revoked => "已吊销 (revoked)",
                _ => "未加入",
            };
            SignPubB64 = st.Identity.SignPubB64;
            KxPubB64 = st.Identity.KxPubB64;
        }
        finally
        {
            _suppressUpdates = false;
        }
    }

    partial void OnAutoSyncClipboardChanged(bool value)
    {
        if (_suppressUpdates) return;
        _host.SyncEngine.UpdateAutoSyncClipboard(value);
    }

    partial void OnAutoWriteIncomingImagesChanged(bool value)
    {
        if (_suppressUpdates) return;
        _host.SyncEngine.UpdateAutoWriteIncomingImages(value);
    }

    partial void OnDefaultTtlHoursChanged(double value)
    {
        if (_suppressUpdates || double.IsNaN(value)) return;
        _host.SyncEngine.UpdateDefaultTtlHours((int)Math.Round(value));
    }

    partial void OnMinimizeToTrayOnCloseChanged(bool value)
    {
        if (_suppressUpdates) return;
        _host.SyncEngine.UpdateMinimizeToTrayOnClose(value);
    }

    partial void OnRunAtStartupChanged(bool value)
    {
        if (_suppressUpdates) return;
        StartupService.SetEnabled(value);
    }

    partial void OnPlatformSelectedIndexChanged(int value)
    {
        if (_suppressUpdates || !CanChangePlatform) return;
        var platform = value == 1 ? DevicePlatforms.Cli : DevicePlatforms.Windows;
        _host.SyncEngine.UpdateUnjoinedPlatform(platform);
    }

    [RelayCommand]
    public void SaveServerUrl()
    {
        var trimmed = ServerUrl.Trim();
        if (string.IsNullOrWhiteSpace(trimmed)) return;
        _host.SyncEngine.UpdateServerUrl(trimmed, reconnectIfActive: true);
        ShowNotice($"服务端地址已保存为 {trimmed}");
    }

    [RelayCommand]
    public async Task TestHealthAsync()
    {
        var candidate = ServerUrl.Trim();
        if (string.IsNullOrWhiteSpace(candidate)) return;

        IsCheckingHealth = true;
        HasHealthResult = false;
        try
        {
            using var client = new SnapBeamApiClient(candidate);
            var resp = await client.HealthzAsync();
            HealthSucceeded = true;
            HealthResultText = $"连接正常（status={resp.Status}, version={resp.Version}）";
            HasHealthResult = true;
        }
        catch (Exception ex)
        {
            HealthSucceeded = false;
            HealthResultText = $"连接失败：{ex.Message}";
            HasHealthResult = true;
        }
        finally
        {
            IsCheckingHealth = false;
        }
    }

    [RelayCommand]
    public void SaveDeviceName()
    {
        var trimmed = DeviceName.Trim();
        if (string.IsNullOrWhiteSpace(trimmed)) return;
        _host.SyncEngine.UpdateDeviceName(trimmed);
        ShowNotice("本机设备名称已更新。");
    }

    [RelayCommand]
    public void OpenInboxFolder()
    {
        try
        {
            var inbox = _host.KeyStore.EnsureInboxDirectory();
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{inbox}\"",
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            ShowNotice($"打开目录失败：{ex.Message}");
        }
    }

    [RelayCommand]
    public void CopyDeviceId()
    {
        if (string.IsNullOrWhiteSpace(DeviceId)) return;
        _host.ClipboardMonitor.WriteText(DeviceId);
        ShowNotice("设备 ID 已复制到剪贴板。");
    }

    public void ResetLocalVaultAndIdentity()
    {
        _host.SyncEngine.ResetLocalVaultAndRegenerateIdentity();
        ShowNotice("已重置本地空间配置并生成新的 Ed25519 / X25519 设备密钥对。");
    }

    private void ShowNotice(string text)
    {
        NoticeMessage = text;
        HasNotice = true;
    }

    public void Dispose()
    {
        _host.SyncEngine.StateChanged -= OnEngineChanged;
    }
}
