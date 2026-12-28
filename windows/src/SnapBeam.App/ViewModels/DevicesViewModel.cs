using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SnapBeam.App.Services;
using SnapBeam.Core.Crypto;
using SnapBeam.Core.Models;
using SnapBeam.Core.Network;

namespace SnapBeam.App.ViewModels;

public sealed class DeviceCardModel
{
    public DeviceInfo Device { get; }
    public bool IsSelf { get; }
    public string SasCodeRaw { get; }
    public string SasGrouped => SnapBeamCrypto.FormatSasGrouped(SasCodeRaw);
    public string DisplayName => string.IsNullOrWhiteSpace(Device.Name) ? Device.DeviceId : Device.Name;
    public string ShortDeviceId => Device.DeviceId.Length > 14 ? Device.DeviceId[..14] + "…" : Device.DeviceId;
    public bool IsPending => Device.Status == DeviceStatuses.Pending;
    public bool IsActive => Device.Status == DeviceStatuses.Active;
    public bool IsRevoked => Device.Status == DeviceStatuses.Revoked;
    public bool CanRevoke => IsActive && !IsSelf;

    public string StatusLabel => (IsSelf, Device.Status) switch
    {
        (true, _) => "本机",
        (_, DeviceStatuses.Pending) => "待批准",
        (_, DeviceStatuses.Revoked) => "已吊销",
        _ => "活跃",
    };

    public string PlatformLabel => Device.Platform.ToLowerInvariant() switch
    {
        "windows" => "Windows",
        "macos" => "macOS",
        "android" => "Android",
        "linux" => "Linux",
        "cli" => "CLI",
        _ => Device.Platform,
    };

    public string PlatformGlyph => Device.Platform.ToLowerInvariant() switch
    {
        "android" => "\uE8EA", // Phone
        "macos" => "\uE7F8",   // Laptop
        "windows" => "\uE7F4", // Desktop PC
        "linux" => "\uE756",   // CommandPrompt
        _ => "\uE770",         // Devices
    };

    public string SummaryLine => $"{PlatformLabel} · {ShortDeviceId}";

    public DeviceCardModel(DeviceInfo device, bool isSelf, string sasCodeRaw)
    {
        Device = device;
        IsSelf = isSelf;
        SasCodeRaw = sasCodeRaw;
    }
}

public sealed partial class DevicesViewModel : ObservableObject, IDisposable
{
    private readonly AppHost _host;

    public ObservableCollection<DeviceCardModel> PendingDevices { get; } = [];
    public ObservableCollection<DeviceCardModel> AuthorizedDevices { get; } = [];

    [ObservableProperty] public partial bool IsUninitializedOrRevoked { get; set; } = true;
    [ObservableProperty] public partial bool IsRevoked { get; set; }
    [ObservableProperty] public partial bool IsPendingApproval { get; set; }
    [ObservableProperty] public partial bool IsActiveVault { get; set; }
    [ObservableProperty] public partial bool HasPendingDevices { get; set; }
    [ObservableProperty] public partial bool IsBusy { get; set; }

    [ObservableProperty] public partial string ServerUrlInput { get; set; } = "http://127.0.0.1:8787";
    [ObservableProperty] public partial string PairCodeInput { get; set; } = string.Empty;
    [ObservableProperty] public partial string BootstrapTokenInput { get; set; } = string.Empty;

    [ObservableProperty] public partial string VaultId { get; set; } = string.Empty;
    [ObservableProperty] public partial int CurrentEpoch { get; set; }
    public int NextEpoch => CurrentEpoch + 1;
    [ObservableProperty] public partial string PendingSasGrouped { get; set; } = "--- ---";

    [ObservableProperty] public partial bool HasActivePairing { get; set; }
    [ObservableProperty] public partial string ActivePairingCode { get; set; } = string.Empty;
    [ObservableProperty] public partial string ActivePairingExpiryText { get; set; } = string.Empty;

    [ObservableProperty] public partial string LocalDeviceName { get; set; } = string.Empty;
    [ObservableProperty] public partial string LocalDeviceId { get; set; } = string.Empty;
    [ObservableProperty] public partial string LocalPlatform { get; set; } = DevicePlatforms.Windows;
    [ObservableProperty] public partial string LocalSignPubShort { get; set; } = string.Empty;

    [ObservableProperty] public partial string? FeedbackMessage { get; set; }
    [ObservableProperty] public partial bool IsFeedbackError { get; set; }
    [ObservableProperty] public partial bool HasFeedback { get; set; }

    public DevicesViewModel(AppHost host)
    {
        _host = host;
        ServerUrlInput = host.SyncEngine.Config.ServerUrl;
        _host.SyncEngine.StateChanged += OnEngineChanged;
        _host.SyncEngine.DevicesChanged += OnEngineChanged;
        Refresh();
    }

    private void OnEngineChanged()
    {
        _host.RunOnUiThread(Refresh);
    }

    public void Refresh()
    {
        var engine = _host.SyncEngine;
        var st = engine.StateSnapshot;

        IsBusy = engine.IsBusy;
        LocalDeviceName = st.Identity.Name;
        LocalDeviceId = st.Identity.DeviceId;
        LocalPlatform = st.Identity.Platform;
        LocalSignPubShort = st.Identity.SignPubB64.Length > 28
            ? st.Identity.SignPubB64[..28] + "…"
            : st.Identity.SignPubB64;

        VaultId = st.VaultId ?? string.Empty;
        CurrentEpoch = st.CurrentEpoch;
        OnPropertyChanged(nameof(NextEpoch));

        IsRevoked = st.DeviceStatus == DeviceStatuses.Revoked;
        IsPendingApproval = st.DeviceStatus == DeviceStatuses.Pending;
        IsActiveVault = st.DeviceStatus == DeviceStatuses.Active;
        IsUninitializedOrRevoked = !IsPendingApproval && !IsActiveVault;

        if (IsPendingApproval)
        {
            var rawSas = !string.IsNullOrWhiteSpace(st.PendingSasCode)
                ? st.PendingSasCode
                : SnapBeamCrypto.ComputeSas(st.VaultId ?? "", st.Identity.DeviceId, st.Identity.SignPubB64, st.Identity.KxPubB64);
            PendingSasGrouped = SnapBeamCrypto.FormatSasGrouped(rawSas);
        }

        var pairing = engine.ActivePairing;
        if (pairing is not null && pairing.ExpiresAt > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())
        {
            HasActivePairing = true;
            ActivePairingCode = pairing.PairCode;
            var expLocal = DateTimeOffset.FromUnixTimeMilliseconds(pairing.ExpiresAt).ToLocalTime();
            ActivePairingExpiryText = $"有效期至 {expLocal:HH:mm:ss}";
        }
        else
        {
            HasActivePairing = false;
            ActivePairingCode = string.Empty;
            ActivePairingExpiryText = string.Empty;
        }

        PendingDevices.Clear();
        AuthorizedDevices.Clear();

        foreach (var dev in engine.GetDevices())
        {
            var isSelf = string.Equals(dev.DeviceId, st.Identity.DeviceId, StringComparison.Ordinal);
            var sas = engine.ComputeSas(dev) ?? dev.SasCode ?? string.Empty;
            var card = new DeviceCardModel(dev, isSelf, sas);
            if (card.IsPending)
            {
                PendingDevices.Add(card);
            }
            else
            {
                AuthorizedDevices.Add(card);
            }
        }

        HasPendingDevices = PendingDevices.Count > 0;
    }

    [RelayCommand]
    public async Task BootstrapVaultAsync()
    {
        ClearFeedback();
        var server = ServerUrlInput.Trim();
        if (string.IsNullOrWhiteSpace(server))
        {
            SetFeedback("请先填写服务端地址（例如 http://127.0.0.1:8787）。", isError: true);
            return;
        }

        try
        {
            if (IsRevoked)
            {
                _host.SyncEngine.ResetLocalVaultAndRegenerateIdentity();
            }

            _host.SyncEngine.UpdateServerUrl(server, reconnectIfActive: false);
            var token = string.IsNullOrWhiteSpace(BootstrapTokenInput) ? null : BootstrapTokenInput.Trim();
            await _host.SyncEngine.BootstrapVaultAsync(bootstrapToken: token, startSync: true);
            BootstrapTokenInput = string.Empty;
            SetFeedback("已成功创建零知识加密空间（Epoch 1）并连接实时通道。", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback(FormatPlatformAwareError("创建空间失败", ex), isError: true);
        }
    }

    [RelayCommand]
    public async Task JoinWithPairCodeAsync()
    {
        ClearFeedback();
        var server = ServerUrlInput.Trim();
        var code = PairCodeInput.Trim().ToUpperInvariant();
        if (string.IsNullOrWhiteSpace(server) || string.IsNullOrWhiteSpace(code))
        {
            SetFeedback("请填写服务端地址和 8 位一次性配对码。", isError: true);
            return;
        }

        try
        {
            if (IsRevoked)
            {
                _host.SyncEngine.ResetLocalVaultAndRegenerateIdentity();
            }

            _host.SyncEngine.UpdateServerUrl(server, reconnectIfActive: false);
            await _host.SyncEngine.RegisterWithPairCodeAsync(code);
            _host.SyncEngine.StartPendingApprovalPolling();
            PairCodeInput = string.Empty;
            SetFeedback("已提交配对申请，请在主设备上核对 6 位 SAS 安全码后批准。", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback(FormatPlatformAwareError("加入空间失败", ex), isError: true);
        }
    }

    [RelayCommand]
    public async Task CheckPendingStatusAsync()
    {
        ClearFeedback();
        try
        {
            await _host.SyncEngine.CheckPendingStatusOnceAsync();
            if (_host.SyncEngine.DeviceStatus == DeviceStatuses.Active)
            {
                SetFeedback("配对已批准！已自动解包 EpochKey 并连接同步通道。", isError: false);
            }
            else
            {
                SetFeedback("主设备尚未批准，仍在等待中…", isError: false);
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"查询审批状态失败：{ex.Message}", isError: true);
        }
    }

    [RelayCommand]
    public void CancelPendingAndReset()
    {
        _host.SyncEngine.ResetLocalVaultAndRegenerateIdentity();
        SetFeedback("已取消等待并重置本机待审批身份。", isError: false);
    }

    [RelayCommand]
    public async Task GeneratePairCodeAsync()
    {
        ClearFeedback();
        try
        {
            var resp = await _host.SyncEngine.CreatePairingAsync(300);
            SetFeedback($"已生成一次性配对码：{resp.PairCode}（5 分钟有效）。", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"生成配对码失败：{ex.Message}", isError: true);
        }
    }

    [RelayCommand]
    public void CopyPairCode()
    {
        if (string.IsNullOrWhiteSpace(ActivePairingCode)) return;
        _host.ClipboardMonitor.WriteText(ActivePairingCode);
        SetFeedback($"配对码 {ActivePairingCode} 已复制到剪贴板。", isError: false);
    }

    [RelayCommand]
    public void CopyVaultId()
    {
        if (string.IsNullOrWhiteSpace(VaultId)) return;
        _host.ClipboardMonitor.WriteText(VaultId);
        SetFeedback("空间 ID 已复制到剪贴板。", isError: false);
    }

    [RelayCommand]
    public async Task RefreshDevicesAsync()
    {
        if (!IsActiveVault) return;
        ClearFeedback();
        try
        {
            await _host.SyncEngine.RefreshDevicesAsync();
        }
        catch (Exception ex)
        {
            SetFeedback($"刷新设备列表失败：{ex.Message}", isError: true);
        }
    }

    public async Task ApproveDeviceAsync(DeviceCardModel target)
    {
        ClearFeedback();
        try
        {
            await _host.SyncEngine.ApproveDeviceAsync(target.Device.DeviceId);
            SetFeedback($"已批准设备「{target.DisplayName}」并加密分发 EpochKey。", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"批准设备失败：{ex.Message}", isError: true);
        }
    }

    public async Task RevokeDeviceAsync(DeviceCardModel target)
    {
        ClearFeedback();
        try
        {
            await _host.SyncEngine.RevokeDeviceAsync(target.Device.DeviceId);
            SetFeedback($"已吊销设备「{target.DisplayName}」，并无感轮换至 Epoch {_host.SyncEngine.CurrentEpoch}。", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"吊销设备失败：{ex.Message}", isError: true);
        }
    }

    private string FormatPlatformAwareError(string prefix, Exception ex)
    {
        if (ex is SnapBeamApiException apiEx &&
            apiEx.StatusCode == 400 &&
            (apiEx.ErrorCode is "invalid_device" or "invalid_request") &&
            LocalPlatform == DevicePlatforms.Windows)
        {
            return $"{prefix}：{apiEx.Message}。若服务端尚未升级支持 windows 平台，可升级服务端或在「设置 → 协议平台标识」临时切换为 cli 兼容模式。";
        }
        return $"{prefix}：{ex.Message}";
    }

    public void ClearFeedback()
    {
        FeedbackMessage = null;
        HasFeedback = false;
        IsFeedbackError = false;
    }

    private void SetFeedback(string message, bool isError)
    {
        FeedbackMessage = message;
        IsFeedbackError = isError;
        HasFeedback = true;
    }

    public void Dispose()
    {
        _host.SyncEngine.StateChanged -= OnEngineChanged;
        _host.SyncEngine.DevicesChanged -= OnEngineChanged;
    }
}
