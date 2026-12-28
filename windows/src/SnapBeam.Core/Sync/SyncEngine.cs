using System.Text;
using System.Text.Json;
using SnapBeam.Core.Crypto;
using SnapBeam.Core.Models;
using SnapBeam.Core.Network;
using SnapBeam.Core.Storage;

namespace SnapBeam.Core.Sync;

public sealed class SyncEngineException : Exception
{
    public string ErrorCode { get; }

    public SyncEngineException(string errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }
}

public sealed class SyncEngine : IDisposable
{
    private const int MaxHistoryItems = 200;

    public KeyStore KeyStore { get; }
    public SnapBeamApiClient ApiClient { get; }
    private readonly SnapBeamWebSocketClient _wsClient;

    private readonly object _stateLock = new();
    private readonly List<DecryptedItem> _items = [];
    private readonly HashSet<string> _processedItemIds = new(StringComparer.Ordinal);
    private readonly HashSet<string> _burnDeletedItemIds = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Task> _inFlightItems = new(StringComparer.Ordinal);

    private readonly SemaphoreSlim _syncGate = new(1, 1);
    private volatile bool _needsResync;

    private CancellationTokenSource? _pollingCts;
    private IClipboardService? _clipboardService;

    private ConnectionState _connectionState = ConnectionState.Disconnected;
    private CreatePairingResponse? _activePairing;
    private string? _lastError;
    private bool _isBusy;

    public event Action? StateChanged;
    public event Action? ItemsChanged;
    public event Action? DevicesChanged;
    public event Action<string>? ErrorOccurred;

    public SyncEngine(KeyStore keyStore, SnapBeamApiClient? apiClient = null)
    {
        KeyStore = keyStore;
        var initial = keyStore.GetStateSnapshot();
        ApiClient = apiClient ?? new SnapBeamApiClient(initial.Config.ServerUrl);
        _wsClient = new SnapBeamWebSocketClient(ApiClient);
    }

    public DeviceIdentity Identity => KeyStore.Identity;

    public VaultState StateSnapshot => KeyStore.GetStateSnapshot();

    public ConnectionState ConnectionState
    {
        get
        {
            lock (_stateLock) return _connectionState;
        }
        private set
        {
            var changed = false;
            lock (_stateLock)
            {
                if (_connectionState != value)
                {
                    _connectionState = value;
                    changed = true;
                }
            }
            if (changed) RaiseStateChanged();
        }
    }

    public string? VaultId => KeyStore.GetStateSnapshot().VaultId;
    public string? DeviceStatus => KeyStore.GetStateSnapshot().DeviceStatus;
    public int CurrentEpoch => KeyStore.GetStateSnapshot().CurrentEpoch;
    public string? PendingSasCode => KeyStore.GetStateSnapshot().PendingSasCode;

    public CreatePairingResponse? ActivePairing
    {
        get
        {
            lock (_stateLock) return _activePairing;
        }
        private set
        {
            lock (_stateLock) _activePairing = value;
            RaiseStateChanged();
        }
    }

    public string? LastError
    {
        get
        {
            lock (_stateLock) return _lastError;
        }
        private set
        {
            lock (_stateLock) _lastError = value;
            RaiseStateChanged();
            if (!string.IsNullOrWhiteSpace(value))
            {
                ErrorOccurred?.Invoke(value);
            }
        }
    }

    public bool IsBusy
    {
        get
        {
            lock (_stateLock) return _isBusy;
        }
        private set
        {
            lock (_stateLock) _isBusy = value;
            RaiseStateChanged();
        }
    }

    public IReadOnlyList<DeviceInfo> GetDevices()
    {
        var snapshot = KeyStore.GetStateSnapshot();
        return snapshot.KnownDevices.Values
            .OrderBy(d => d.CreatedAt ?? 0L)
            .ThenBy(d => d.DeviceId, StringComparer.Ordinal)
            .ToList();
    }

    public IReadOnlyList<DecryptedItem> GetItems()
    {
        lock (_stateLock)
        {
            return _items.ToList();
        }
    }

    public AppConfig Config => KeyStore.GetStateSnapshot().Config;

    public void UpdateServerUrl(string newServerUrl, bool reconnectIfActive = true)
    {
        var normalized = SnapBeamApiClient.NormalizeBaseUrl(newServerUrl);
        if (string.IsNullOrWhiteSpace(normalized)) return;

        var current = KeyStore.GetStateSnapshot();
        if (string.Equals(current.Config.ServerUrl, normalized, StringComparison.Ordinal))
        {
            return;
        }

        ApiClient.BaseUrl = normalized;
        KeyStore.Update(st => st.Config.ServerUrl = normalized);
        RaiseStateChanged();

        if (reconnectIfActive && current.DeviceStatus == DeviceStatuses.Active)
        {
            Stop();
            Start();
        }
    }

    public void UpdateAutoSyncClipboard(bool enabled)
    {
        KeyStore.Update(st => st.Config.AutoSyncClipboard = enabled);
        RaiseStateChanged();
    }

    public void UpdateAutoWriteIncomingImages(bool enabled)
    {
        KeyStore.Update(st => st.Config.AutoWriteIncomingImages = enabled);
        RaiseStateChanged();
    }

    public void UpdateDefaultTtlHours(int ttlHours)
    {
        var clamped = Math.Clamp(ttlHours, 1, 720);
        KeyStore.Update(st => st.Config.DefaultTtlHours = clamped);
        RaiseStateChanged();
    }

    public void UpdateMinimizeToTrayOnClose(bool enabled)
    {
        KeyStore.Update(st => st.Config.MinimizeToTrayOnClose = enabled);
        RaiseStateChanged();
    }

    public void UpdateDeviceName(string name)
    {
        var trimmed = name.Trim();
        if (string.IsNullOrWhiteSpace(trimmed)) return;
        KeyStore.Update(st => st.Identity.Name = trimmed);
        RaiseStateChanged();
    }

    public void UpdateUnjoinedPlatform(string platform)
    {
        var st = KeyStore.GetStateSnapshot();
        if (!string.IsNullOrWhiteSpace(st.VaultId))
        {
            return;
        }
        KeyStore.Update(s => s.Identity.Platform = platform);
        RaiseStateChanged();
    }

    public void AttachClipboardService(IClipboardService clipboardService)
    {
        if (_clipboardService is not null)
        {
            _clipboardService.ClipboardChanged -= OnLocalClipboardChanged;
        }

        _clipboardService = clipboardService;
        _clipboardService.ClipboardChanged += OnLocalClipboardChanged;
    }

    private void OnLocalClipboardChanged(ClipboardContent content)
    {
        var state = KeyStore.GetStateSnapshot();
        if (!state.Config.AutoSyncClipboard || state.DeviceStatus != DeviceStatuses.Active)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                if (content.Kind == ClipboardContentKind.Text && !string.IsNullOrEmpty(content.Text))
                {
                    await SendTextAsync(content.Text, route: ItemRoutes.Clipboard).ConfigureAwait(false);
                }
                else if (content.Kind == ClipboardContentKind.Image && content.RawBytes.Length > 0)
                {
                    await SendImageAsync(
                        content.RawBytes,
                        filename: string.IsNullOrWhiteSpace(content.Filename) ? "clipboard.png" : content.Filename,
                        mime: string.IsNullOrWhiteSpace(content.Mime) ? "image/png" : content.Mime,
                        route: ItemRoutes.Clipboard).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                HandleError(ex);
            }
        });
    }

    // Lifecycle & Connection

    public void Start()
    {
        var state = KeyStore.GetStateSnapshot();
        if (string.IsNullOrWhiteSpace(state.VaultId))
        {
            return;
        }

        if (state.DeviceStatus == DeviceStatuses.Active)
        {
            ConnectWebSocket();
            _ = Task.Run(async () =>
            {
                try
                {
                    await RefreshMyStatusAndKeysAsync().ConfigureAwait(false);
                    await RefreshDevicesAsync().ConfigureAwait(false);
                    await SyncEventsAsync().ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    HandleError(ex);
                }
            });
        }
        else if (state.DeviceStatus == DeviceStatuses.Pending)
        {
            StartPendingApprovalPolling();
        }
    }

    public void Stop()
    {
        StopPendingPolling();
        _wsClient.Stop();
        ConnectionState = ConnectionState.Disconnected;
    }

    public void ConnectWebSocket()
    {
        if (KeyStore.GetStateSnapshot().DeviceStatus != DeviceStatuses.Active)
        {
            return;
        }

        _wsClient.Start(
            identityProvider: () => KeyStore.Identity,
            onStateChanged: newState => ConnectionState = newState,
            onEvent: ev => HandleIncomingEventAsync(ev, advanceLastSeqSequentially: true),
            onReconnectSync: async () =>
            {
                try
                {
                    await RefreshDevicesAsync().ConfigureAwait(false);
                    await SyncKeyWrapsAsync().ConfigureAwait(false);
                    await SyncEventsAsync().ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    HandleError(ex);
                }
            });
    }

    // Vault Bootstrap & Pairing

    public async Task BootstrapVaultAsync(
        string? customVaultId = null,
        string? bootstrapToken = null,
        bool startSync = true,
        CancellationToken ct = default)
    {
        IsBusy = true;
        LastError = null;
        try
        {
            var newVaultId = string.IsNullOrWhiteSpace(customVaultId)
                ? Guid.NewGuid().ToString("D").ToLowerInvariant()
                : customVaultId.Trim();
            const int epoch = 1;
            var epochKey = SnapBeamCrypto.GenerateSymmetricKey();
            var me = KeyStore.Identity;
            var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

            var selfCert = SnapBeamCrypto.SignDeviceCert(
                newVaultId,
                me.DeviceId,
                me.Platform,
                me.SignPubB64,
                me.KxPubB64,
                me,
                nowMs);

            var selfWrap = SnapBeamCrypto.WrapEpochKey(
                epochKey,
                newVaultId,
                epoch,
                me,
                me.DeviceId,
                me.KxPubB64);

            var req = new BootstrapRequest
            {
                VaultId = newVaultId,
                Device = new BootstrapDevice
                {
                    DeviceId = me.DeviceId,
                    Name = me.Name,
                    Platform = me.Platform,
                    SignPub = me.SignPubB64,
                    KxPub = me.KxPubB64,
                },
                DeviceCert = selfCert,
                KeyWrap = selfWrap,
            };

            var resp = await ApiClient.BootstrapAsync(req, bootstrapToken, ct).ConfigureAwait(false);

            var selfInfo = new DeviceInfo
            {
                DeviceId = me.DeviceId,
                Name = me.Name,
                Platform = me.Platform,
                Status = DeviceStatuses.Active,
                SignPub = me.SignPubB64,
                KxPub = me.KxPubB64,
                SasCode = SnapBeamCrypto.ComputeSas(resp.VaultId, me.DeviceId, me.SignPubB64, me.KxPubB64),
                CreatedAt = nowMs,
                DeviceCert = selfCert,
            };

            KeyStore.Update(st =>
            {
                st.VaultId = resp.VaultId;
                st.DeviceStatus = DeviceStatuses.Active;
                st.CurrentEpoch = resp.CurrentEpoch;
                st.EpochKeys = new Dictionary<string, string>
                {
                    [epoch.ToString()] = Convert.ToBase64String(epochKey),
                };
                st.KnownDevices = new Dictionary<string, DeviceInfo>
                {
                    [me.DeviceId] = selfInfo,
                };
                st.LocalDeviceCert = selfCert;
                st.LastSeq = 0;
                st.PendingPairCode = null;
                st.PendingSasCode = null;
            });

            lock (_stateLock)
            {
                _items.Clear();
                _processedItemIds.Clear();
                _burnDeletedItemIds.Clear();
            }

            RaiseStateChanged();
            RaiseDevicesChanged();
            RaiseItemsChanged();

            if (startSync)
            {
                ConnectWebSocket();
                try
                {
                    await RefreshDevicesAsync(ct).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<CreatePairingResponse> CreatePairingAsync(int ttlSeconds = 300, CancellationToken ct = default)
    {
        var state = KeyStore.GetStateSnapshot();
        if (string.IsNullOrWhiteSpace(state.VaultId))
        {
            throw new SyncEngineException("not_initialized", "Vault is not initialized.");
        }
        if (state.DeviceStatus != DeviceStatuses.Active)
        {
            throw new SyncEngineException("not_active", $"Device is not active (status: {state.DeviceStatus ?? "uninitialized"}).");
        }

        var resp = await WithRevokeCheckAsync(
            () => ApiClient.CreatePairingAsync(state.VaultId, state.Identity, ttlSeconds, ct)).ConfigureAwait(false);
        ActivePairing = resp;
        return resp;
    }

    public async Task<RegisterDeviceResponse> RegisterWithPairCodeAsync(string pairCode, CancellationToken ct = default)
    {
        IsBusy = true;
        LastError = null;
        try
        {
            var trimmed = pairCode.Trim().ToUpperInvariant();
            var me = KeyStore.Identity;
            var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var req = SnapBeamCrypto.SignRegisterRequest(trimmed, me, nowMs);
            var resp = await ApiClient.RegisterDeviceAsync(req, ct).ConfigureAwait(false);

            var expectedSas = SnapBeamCrypto.ComputeSas(resp.VaultId, me.DeviceId, me.SignPubB64, me.KxPubB64);
            if (!string.Equals(expectedSas, resp.SasCode, StringComparison.Ordinal))
            {
                throw new SyncEngineException("key_mismatch", "Server SAS code mismatch for local device keys.");
            }

            KeyStore.Update(st =>
            {
                st.VaultId = resp.VaultId;
                st.DeviceStatus = resp.Status;
                st.PendingPairCode = trimmed;
                st.PendingSasCode = resp.SasCode;
                st.LastSeq = 0;
                st.EpochKeys.Clear();
                st.KnownDevices.Clear();
                st.LocalDeviceCert = null;
            });

            RaiseStateChanged();
            return resp;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task WaitForApprovalAsync(
        TimeSpan? timeout = null,
        TimeSpan? pollInterval = null,
        bool startSync = true,
        CancellationToken ct = default)
    {
        var effectiveTimeout = timeout ?? TimeSpan.FromMinutes(5);
        var effectiveInterval = pollInterval ?? TimeSpan.FromMilliseconds(1500);
        var deadline = DateTimeOffset.UtcNow + effectiveTimeout;

        while (DateTimeOffset.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            var statusResp = await ApiClient.GetMyStatusAsync(KeyStore.Identity, ct).ConfigureAwait(false);
            if (statusResp.Status == DeviceStatuses.Revoked)
            {
                KeyStore.Update(st => st.DeviceStatus = DeviceStatuses.Revoked);
                RaiseStateChanged();
                throw new SyncEngineException("device_revoked", "Current device has been revoked.");
            }

            if (statusResp.Status == DeviceStatuses.Active)
            {
                await CompleteActivationAsync(statusResp, startSync, ct).ConfigureAwait(false);
                return;
            }

            await Task.Delay(effectiveInterval, ct).ConfigureAwait(false);
        }

        throw new SyncEngineException("pairing_timed_out", "Timed out waiting for pairing approval.");
    }

    public void StartPendingApprovalPolling()
    {
        StopPendingPolling();
        var cts = new CancellationTokenSource();
        lock (_stateLock)
        {
            _pollingCts = cts;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await WaitForApprovalAsync(
                    timeout: TimeSpan.FromMinutes(10),
                    pollInterval: TimeSpan.FromSeconds(2),
                    startSync: true,
                    ct: cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                HandleError(ex);
            }
        });
    }

    public async Task CheckPendingStatusOnceAsync(CancellationToken ct = default)
    {
        IsBusy = true;
        LastError = null;
        try
        {
            var statusResp = await ApiClient.GetMyStatusAsync(KeyStore.Identity, ct).ConfigureAwait(false);
            if (statusResp.Status == DeviceStatuses.Revoked)
            {
                KeyStore.Update(st => st.DeviceStatus = DeviceStatuses.Revoked);
                Stop();
                RaiseStateChanged();
                throw new SyncEngineException("device_revoked", "Current device has been revoked.");
            }
            if (statusResp.Status == DeviceStatuses.Active)
            {
                StopPendingPolling();
                await CompleteActivationAsync(statusResp, startSync: true, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    public void ResetLocalVaultAndRegenerateIdentity()
    {
        Stop();
        var current = KeyStore.GetStateSnapshot();
        var freshIdentity = SnapBeamCrypto.GenerateIdentity(
            current.Identity.Name,
            platform: current.Identity.Platform);

        KeyStore.Update(st =>
        {
            st.Identity = freshIdentity;
            st.VaultId = null;
            st.DeviceStatus = null;
            st.CurrentEpoch = 0;
            st.EpochKeys.Clear();
            st.KnownDevices.Clear();
            st.LastSeq = 0;
            st.LocalDeviceCert = null;
            st.PendingPairCode = null;
            st.PendingSasCode = null;
        });

        lock (_stateLock)
        {
            _items.Clear();
            _processedItemIds.Clear();
            _burnDeletedItemIds.Clear();
            _activePairing = null;
            _lastError = null;
        }

        RaiseStateChanged();
        RaiseDevicesChanged();
        RaiseItemsChanged();
    }

    private async Task CompleteActivationAsync(DeviceStatusResponse statusResp, bool startSync, CancellationToken ct)
    {
        var deviceList = await WithRevokeCheckAsync(
            () => ApiClient.ListDevicesAsync(KeyStore.Identity, ct)).ConfigureAwait(false);
        MergeTrustedDevices(deviceList.Devices, statusResp.VaultId);

        List<KeyWrap> wrapsToProcess;
        if (statusResp.KeyWraps.Count > 0)
        {
            wrapsToProcess = statusResp.KeyWraps;
        }
        else
        {
            var wrapsResp = await WithRevokeCheckAsync(
                () => ApiClient.GetKeyWrapsAsync(KeyStore.Identity, null, ct)).ConfigureAwait(false);
            wrapsToProcess = wrapsResp.KeyWraps;
        }

        if (statusResp.DeviceCert is not null)
        {
            var known = KeyStore.GetStateSnapshot().KnownDevices;
            if (!VerifySingleCert(statusResp.DeviceCert, statusResp.VaultId, known))
            {
                throw new SyncEngineException("invalid_device_cert", $"Invalid DeviceCert for {KeyStore.Identity.DeviceId}.");
            }
        }

        UnwrapAndPersistKeyWraps(wrapsToProcess, statusResp.VaultId, statusResp.CurrentEpoch);

        KeyStore.Update(st =>
        {
            st.VaultId = statusResp.VaultId;
            st.DeviceStatus = DeviceStatuses.Active;
            st.CurrentEpoch = Math.Max(st.CurrentEpoch, statusResp.CurrentEpoch);
            st.LocalDeviceCert = statusResp.DeviceCert;
            st.PendingPairCode = null;
            st.PendingSasCode = null;
        });

        RaiseStateChanged();
        RaiseDevicesChanged();

        if (startSync)
        {
            ConnectWebSocket();
            await SyncEventsAsync(ct: ct).ConfigureAwait(false);
        }
    }

    // Devices, Approval & Revocation

    public async Task<IReadOnlyList<DeviceInfo>> RefreshDevicesAsync(CancellationToken ct = default)
    {
        var state = KeyStore.GetStateSnapshot();
        if (string.IsNullOrWhiteSpace(state.VaultId))
        {
            throw new SyncEngineException("not_initialized", "Vault is not initialized.");
        }

        var resp = await WithRevokeCheckAsync(
            () => ApiClient.ListDevicesAsync(state.Identity, ct)).ConfigureAwait(false);
        MergeTrustedDevices(resp.Devices, state.VaultId);
        KeyStore.Update(st => st.CurrentEpoch = Math.Max(st.CurrentEpoch, resp.CurrentEpoch));

        RaiseStateChanged();
        RaiseDevicesChanged();
        return GetDevices();
    }

    public async Task RefreshMyStatusAndKeysAsync(CancellationToken ct = default)
    {
        var statusResp = await ApiClient.GetMyStatusAsync(KeyStore.Identity, ct).ConfigureAwait(false);
        if (statusResp.Status == DeviceStatuses.Revoked)
        {
            KeyStore.Update(st => st.DeviceStatus = DeviceStatuses.Revoked);
            Stop();
            RaiseStateChanged();
            throw new SyncEngineException("device_revoked", "Current device has been revoked.");
        }

        if (statusResp.Status == DeviceStatuses.Active)
        {
            await RefreshDevicesAsync(ct).ConfigureAwait(false);
            if (statusResp.KeyWraps.Count > 0)
            {
                UnwrapAndPersistKeyWraps(statusResp.KeyWraps, statusResp.VaultId, statusResp.CurrentEpoch);
            }
            await SyncKeyWrapsAsync(ct: ct).ConfigureAwait(false);
        }
    }

    public async Task SyncKeyWrapsAsync(int? epoch = null, CancellationToken ct = default)
    {
        var state = KeyStore.GetStateSnapshot();
        if (string.IsNullOrWhiteSpace(state.VaultId))
        {
            throw new SyncEngineException("not_initialized", "Vault is not initialized.");
        }

        var wrapsResp = await WithRevokeCheckAsync(
            () => ApiClient.GetKeyWrapsAsync(state.Identity, epoch, ct)).ConfigureAwait(false);

        if (wrapsResp.KeyWraps.Count > 0)
        {
            var latestKnown = KeyStore.GetStateSnapshot().KnownDevices;
            if (wrapsResp.KeyWraps.Any(w => !latestKnown.ContainsKey(w.SenderDeviceId)))
            {
                await RefreshDevicesAsync(ct).ConfigureAwait(false);
            }

            UnwrapAndPersistKeyWraps(wrapsResp.KeyWraps, state.VaultId, wrapsResp.CurrentEpoch);
        }

        RaiseStateChanged();
    }

    public async Task ApproveDeviceAsync(string deviceId, CancellationToken ct = default)
    {
        IsBusy = true;
        LastError = null;
        try
        {
            var state = KeyStore.GetStateSnapshot();
            if (string.IsNullOrWhiteSpace(state.VaultId))
            {
                throw new SyncEngineException("not_initialized", "Vault is not initialized.");
            }
            if (state.DeviceStatus != DeviceStatuses.Active)
            {
                throw new SyncEngineException("not_active", "Device is not active.");
            }

            var vaultId = state.VaultId;
            await RefreshDevicesAsync(ct).ConfigureAwait(false);
            state = KeyStore.GetStateSnapshot();

            if (!state.KnownDevices.TryGetValue(deviceId, out var target))
            {
                throw new SyncEngineException("device_not_found", $"Device not found: {deviceId}");
            }
            if (target.Status != DeviceStatuses.Pending)
            {
                throw new SyncEngineException("device_not_pending", $"Device is not pending: {deviceId}");
            }

            var epoch = state.CurrentEpoch;
            var epochKey = KeyStore.GetEpochKeyData(epoch);
            var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

            var cert = SnapBeamCrypto.SignDeviceCert(
                vaultId,
                target.DeviceId,
                target.Platform,
                target.SignPub,
                target.KxPub,
                state.Identity,
                nowMs);

            var wrap = SnapBeamCrypto.WrapEpochKey(
                epochKey,
                vaultId,
                epoch,
                state.Identity,
                target.DeviceId,
                target.KxPub);

            await WithRevokeCheckAsync(() => ApiClient.ApproveDeviceAsync(
                deviceId,
                new ApproveDeviceRequest { DeviceCert = cert, KeyWrap = wrap },
                state.Identity,
                ct)).ConfigureAwait(false);

            ActivePairing = null;
            await RefreshDevicesAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RevokeDeviceAsync(string targetDeviceId, CancellationToken ct = default)
    {
        IsBusy = true;
        LastError = null;
        try
        {
            var state = KeyStore.GetStateSnapshot();
            if (string.IsNullOrWhiteSpace(state.VaultId))
            {
                throw new SyncEngineException("not_initialized", "Vault is not initialized.");
            }
            if (state.DeviceStatus != DeviceStatuses.Active)
            {
                throw new SyncEngineException("not_active", "Device is not active.");
            }

            var vaultId = state.VaultId;
            await RefreshDevicesAsync(ct).ConfigureAwait(false);
            state = KeyStore.GetStateSnapshot();

            if (!state.KnownDevices.ContainsKey(targetDeviceId))
            {
                throw new SyncEngineException("device_not_found", $"Device not found: {targetDeviceId}");
            }

            var newEpoch = state.CurrentEpoch + 1;
            var newEpochKey = SnapBeamCrypto.GenerateSymmetricKey();
            var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

            var revokeStmt = SnapBeamCrypto.SignRevokeStatement(
                vaultId,
                targetDeviceId,
                newEpoch,
                state.Identity,
                nowMs);

            var remainingActive = state.KnownDevices.Values
                .Where(d => d.Status == DeviceStatuses.Active && d.DeviceId != targetDeviceId)
                .ToList();

            var wraps = new List<KeyWrap>(remainingActive.Count);
            foreach (var member in remainingActive)
            {
                if (member.DeviceId != state.Identity.DeviceId &&
                    !VerifyDeviceCertChain(member.DeviceId, state.KnownDevices, vaultId))
                {
                    throw new SyncEngineException("invalid_device_cert", $"Invalid DeviceCert chain for {member.DeviceId}.");
                }

                wraps.Add(SnapBeamCrypto.WrapEpochKey(
                    newEpochKey,
                    vaultId,
                    newEpoch,
                    state.Identity,
                    member.DeviceId,
                    member.KxPub));
            }

            var resp = await WithRevokeCheckAsync(() => ApiClient.RevokeDeviceAsync(
                targetDeviceId,
                new RevokeDeviceRequest { Revoke = revokeStmt, KeyWraps = wraps },
                state.Identity,
                ct)).ConfigureAwait(false);

            KeyStore.Update(st =>
            {
                st.CurrentEpoch = resp.CurrentEpoch;
                st.EpochKeys[newEpoch.ToString()] = Convert.ToBase64String(newEpochKey);
                if (st.KnownDevices.TryGetValue(targetDeviceId, out var revokedInfo))
                {
                    st.KnownDevices[targetDeviceId] = revokedInfo with { Status = DeviceStatuses.Revoked };
                }
            });

            if (targetDeviceId == state.Identity.DeviceId)
            {
                KeyStore.Update(st => st.DeviceStatus = DeviceStatuses.Revoked);
                Stop();
            }
            else
            {
                try
                {
                    await RefreshDevicesAsync(ct).ConfigureAwait(false);
                }
                catch
                {
                }
            }

            RaiseStateChanged();
            RaiseDevicesChanged();
        }
        finally
        {
            IsBusy = false;
        }
    }

    public string? ComputeSas(DeviceInfo device)
    {
        var vaultId = KeyStore.GetStateSnapshot().VaultId;
        if (string.IsNullOrWhiteSpace(vaultId))
        {
            return device.SasCode;
        }
        return SnapBeamCrypto.ComputeSas(vaultId, device.DeviceId, device.SignPub, device.KxPub);
    }

    // Sending Items

    public Task<DecryptedItem> SendTextAsync(
        string text,
        string originApp = "dev.finall.snapbeam.windows",
        string route = ItemRoutes.Clipboard,
        bool burnAfterRead = false,
        int? ttlHours = null,
        CancellationToken ct = default)
    {
        return SendRawContentAsync(
            Encoding.UTF8.GetBytes(text),
            ItemKinds.Text,
            "text/plain; charset=utf-8",
            string.Empty,
            originApp,
            route,
            burnAfterRead,
            ttlHours,
            ct);
    }

    public Task<DecryptedItem> SendImageAsync(
        byte[] imageBytes,
        string filename = "clipboard.png",
        string mime = "image/png",
        string originApp = "dev.finall.snapbeam.windows",
        string route = ItemRoutes.Inbox,
        bool burnAfterRead = false,
        int? ttlHours = null,
        CancellationToken ct = default)
    {
        return SendRawContentAsync(
            imageBytes,
            ItemKinds.Image,
            mime,
            filename,
            originApp,
            route,
            burnAfterRead,
            ttlHours,
            ct);
    }

    public async Task<DecryptedItem> SendFileAsync(
        string filePath,
        string originApp = "dev.finall.snapbeam.windows",
        string route = ItemRoutes.Inbox,
        bool burnAfterRead = false,
        int? ttlHours = null,
        CancellationToken ct = default)
    {
        var info = new FileInfo(filePath);
        if (!info.Exists)
        {
            throw new FileNotFoundException("File not found.", filePath);
        }
        if (info.Length > SnapBeamCrypto.MaxBlobSize - 4096)
        {
            throw new InvalidOperationException("文件超过 25 MB 限制。");
        }

        var data = await File.ReadAllBytesAsync(filePath, ct).ConfigureAwait(false);
        var filename = info.Name;
        var mime = InferMimeType(filename);
        var kind = mime.StartsWith("image/", StringComparison.OrdinalIgnoreCase) ? ItemKinds.Image : ItemKinds.File;
        return await SendRawContentAsync(
            data,
            kind,
            mime,
            filename,
            originApp,
            route,
            burnAfterRead,
            ttlHours,
            ct).ConfigureAwait(false);
    }

    private async Task<DecryptedItem> SendRawContentAsync(
        byte[] data,
        string kind,
        string mime,
        string filename,
        string originApp,
        string route,
        bool burnAfterRead,
        int? ttlHours,
        CancellationToken ct)
    {
        LastError = null;
        var state = KeyStore.GetStateSnapshot();
        if (string.IsNullOrWhiteSpace(state.VaultId))
        {
            throw new SyncEngineException("not_initialized", "Vault is not initialized.");
        }
        if (state.DeviceStatus != DeviceStatuses.Active)
        {
            throw new SyncEngineException("not_active", $"Device is not active (status: {state.DeviceStatus ?? "uninitialized"}).");
        }

        var epoch = state.CurrentEpoch;
        var epochKey = KeyStore.GetEpochKeyData(epoch);
        var effectiveTtlHours = Math.Max(1, ttlHours ?? state.Config.DefaultTtlHours);
        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var expiresAt = nowMs + effectiveTtlHours * 3_600_000L;

        var bundle = SnapBeamCrypto.EncryptAndSignSyncItem(
            state.VaultId,
            state.Identity,
            epoch,
            epochKey,
            kind,
            data,
            mime,
            filename,
            originApp,
            route,
            burnAfterRead,
            expiresAt);

        if (bundle.IsBlobUploadRequired)
        {
            await WithRevokeCheckAsync(() => ApiClient.UploadBlobAsync(
                bundle.Item.BlobId,
                bundle.Ciphertext,
                expiresAt,
                state.Identity,
                ct)).ConfigureAwait(false);
        }

        var createResp = await WithRevokeCheckAsync(
            () => ApiClient.CreateItemAsync(bundle.Item, state.Identity, ct)).ConfigureAwait(false);

        var decrypted = new DecryptedItem
        {
            ItemId = bundle.Item.ItemId,
            VaultId = state.VaultId,
            SenderDeviceId = state.Identity.DeviceId,
            SenderName = state.Identity.Name,
            Epoch = epoch,
            Seq = createResp.Seq,
            Kind = kind,
            Meta = bundle.Meta,
            RawContent = data,
            LocalFilePath = null,
            CreatedAt = createResp.CreatedAt,
            ExpiresAt = expiresAt,
            BurnAfterRead = burnAfterRead,
            IsOutgoing = true,
        };

        lock (_stateLock)
        {
            _processedItemIds.Add(decrypted.ItemId);
        }
        InsertOrUpdateItem(decrypted);
        return decrypted;
    }

    // Event Sync & Item Decryption

    public async Task SyncEventsAsync(int limit = 100, CancellationToken ct = default)
    {
        _needsResync = true;
        await _syncGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            while (_needsResync)
            {
                _needsResync = false;
                await PerformSyncEventsPassAsync(limit, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            _syncGate.Release();
        }
    }

    private async Task PerformSyncEventsPassAsync(int limit, CancellationToken ct)
    {
        while (true)
        {
            var state = KeyStore.GetStateSnapshot();
            if (state.DeviceStatus != DeviceStatuses.Active)
            {
                break;
            }

            var after = state.LastSeq;
            var resp = await WithRevokeCheckAsync(
                () => ApiClient.GetEventsAsync(after, limit, state.Identity, ct)).ConfigureAwait(false);

            if (resp.Events.Count == 0)
            {
                if (resp.LatestSeq > after)
                {
                    KeyStore.Update(st => st.LastSeq = Math.Max(st.LastSeq, resp.LatestSeq));
                }
                break;
            }

            foreach (var ev in resp.Events)
            {
                await HandleIncomingEventAsync(ev, advanceLastSeqSequentially: false, ct).ConfigureAwait(false);
            }

            var maxBatchSeq = resp.Events.Max(e => e.Seq);
            if (maxBatchSeq > after)
            {
                KeyStore.Update(st => st.LastSeq = Math.Max(st.LastSeq, maxBatchSeq));
            }

            if (resp.Events.Count < limit)
            {
                break;
            }
        }
    }

    public async Task DeleteItemAsync(string itemId, CancellationToken ct = default)
    {
        bool alreadyBurned;
        lock (_stateLock)
        {
            alreadyBurned = _burnDeletedItemIds.Remove(itemId);
        }

        if (!alreadyBurned)
        {
            try
            {
                await WithRevokeCheckAsync(
                    () => ApiClient.DeleteItemAsync(itemId, KeyStore.Identity, ct)).ConfigureAwait(false);
            }
            catch (SnapBeamApiException ex) when (ex.StatusCode == 404)
            {
                // Already deleted on server
            }
        }

        bool removed;
        lock (_stateLock)
        {
            removed = _items.RemoveAll(i => i.ItemId == itemId) > 0;
        }
        if (removed)
        {
            RaiseItemsChanged();
        }
    }

    public async Task HandleIncomingEventAsync(
        SyncEvent ev,
        bool advanceLastSeqSequentially = true,
        CancellationToken ct = default)
    {
        try
        {
            switch (ev.Type)
            {
                case SyncEventTypes.ItemCreated:
                {
                    var syncItem = ev.DecodePayload<SyncItem>();
                    if (syncItem is not null)
                    {
                        await ProcessIncomingSyncItemAsync(syncItem, ev.Seq, ev.CreatedAt, ct).ConfigureAwait(false);
                    }
                    break;
                }
                case SyncEventTypes.ItemDeleted:
                {
                    var deleted = ev.DecodePayload<ItemDeletedPayload>();
                    if (deleted is not null)
                    {
                        var removed = false;
                        lock (_stateLock)
                        {
                            if (!_burnDeletedItemIds.Contains(deleted.ItemId))
                            {
                                removed = _items.RemoveAll(i => i.ItemId == deleted.ItemId) > 0;
                            }
                        }
                        if (removed)
                        {
                            RaiseItemsChanged();
                        }
                    }
                    break;
                }
                case SyncEventTypes.DevicePending:
                    try { await RefreshDevicesAsync(ct).ConfigureAwait(false); } catch { }
                    break;
                case SyncEventTypes.DeviceApproved:
                    try { await RefreshDevicesAsync(ct).ConfigureAwait(false); } catch { }
                    try { await SyncKeyWrapsAsync(ct: ct).ConfigureAwait(false); } catch { }
                    break;
                case SyncEventTypes.DeviceRevoked:
                {
                    var revokedId = ExtractRevokedDeviceId(ev.Payload);
                    if (string.Equals(revokedId, KeyStore.Identity.DeviceId, StringComparison.Ordinal))
                    {
                        KeyStore.Update(st => st.DeviceStatus = DeviceStatuses.Revoked);
                        Stop();
                        LastError = "Current device has been revoked.";
                        RaiseStateChanged();
                        return;
                    }
                    try { await RefreshDevicesAsync(ct).ConfigureAwait(false); } catch { }
                    try { await SyncKeyWrapsAsync(ct: ct).ConfigureAwait(false); } catch { }
                    break;
                }
                case SyncEventTypes.EpochRotated:
                    try { await SyncKeyWrapsAsync(ct: ct).ConfigureAwait(false); } catch { }
                    try { await RefreshDevicesAsync(ct).ConfigureAwait(false); } catch { }
                    break;
            }

            if (advanceLastSeqSequentially)
            {
                var currentSeq = KeyStore.GetStateSnapshot().LastSeq;
                if (ev.Seq == currentSeq + 1)
                {
                    KeyStore.Update(st => st.LastSeq = Math.Max(st.LastSeq, ev.Seq));
                }
                else if (ev.Seq > currentSeq + 1)
                {
                    _ = Task.Run(async () =>
                    {
                        try { await SyncEventsAsync().ConfigureAwait(false); } catch { }
                    });
                }
            }
        }
        catch (Exception ex)
        {
            HandleError(ex);
        }
    }

    private async Task ProcessIncomingSyncItemAsync(SyncItem item, long seq, long createdAt, CancellationToken ct)
    {
        var myVaultId = KeyStore.GetStateSnapshot().VaultId;
        if (string.IsNullOrWhiteSpace(myVaultId) || !string.Equals(item.VaultId, myVaultId, StringComparison.Ordinal))
        {
            return;
        }

        Task? existingTask;
        Task createdTask;
        lock (_stateLock)
        {
            if (_processedItemIds.Contains(item.ItemId) || _burnDeletedItemIds.Contains(item.ItemId))
            {
                return;
            }

            if (_inFlightItems.TryGetValue(item.ItemId, out existingTask))
            {
                createdTask = existingTask;
            }
            else
            {
                createdTask = PerformProcessIncomingSyncItemAsync(item, myVaultId, seq, createdAt, ct);
                _inFlightItems[item.ItemId] = createdTask;
            }
        }

        if (existingTask is not null)
        {
            await existingTask.ConfigureAwait(false);
            return;
        }

        try
        {
            await createdTask.ConfigureAwait(false);
        }
        finally
        {
            lock (_stateLock)
            {
                _inFlightItems.Remove(item.ItemId);
            }
        }
    }

    private async Task PerformProcessIncomingSyncItemAsync(
        SyncItem item,
        string myVaultId,
        long seq,
        long createdAt,
        CancellationToken ct)
    {
        lock (_stateLock)
        {
            if (_processedItemIds.Contains(item.ItemId) || _burnDeletedItemIds.Contains(item.ItemId))
            {
                return;
            }
        }

        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (item.ExpiresAt > 0 && nowMs > item.ExpiresAt)
        {
            return;
        }

        var myIdentity = KeyStore.Identity;
        var isSelf = string.Equals(item.SenderDeviceId, myIdentity.DeviceId, StringComparison.Ordinal);

        var known = KeyStore.GetStateSnapshot().KnownDevices;
        if (!known.ContainsKey(item.SenderDeviceId))
        {
            try { await RefreshDevicesAsync(ct).ConfigureAwait(false); } catch { }
            known = KeyStore.GetStateSnapshot().KnownDevices;
        }

        string senderSignPub;
        string senderName;

        if (isSelf)
        {
            senderSignPub = myIdentity.SignPubB64;
            senderName = myIdentity.Name;
        }
        else
        {
            if (!known.TryGetValue(item.SenderDeviceId, out var senderDevice) ||
                senderDevice.Status != DeviceStatuses.Active)
            {
                throw new SyncEngineException("untrusted_device", $"Rejected item from untrusted or revoked device: {item.SenderDeviceId}");
            }

            if (!VerifyDeviceCertChain(senderDevice.DeviceId, known, myVaultId))
            {
                throw new SyncEngineException("invalid_device_cert", $"Invalid DeviceCert chain for device: {senderDevice.DeviceId}");
            }

            senderSignPub = senderDevice.SignPub;
            senderName = string.IsNullOrWhiteSpace(senderDevice.Name) ? senderDevice.DeviceId : senderDevice.Name;
        }

        // Verify SyncItem Ed25519 signature BEFORE fetching blob or decrypting
        if (!SnapBeamCrypto.VerifySyncItemSignature(item, senderSignPub))
        {
            throw new SnapBeamCryptoException("SyncItem signature verification failed.");
        }

        byte[] ciphertext;
        if (!string.IsNullOrWhiteSpace(item.BlobId))
        {
            ciphertext = await WithRevokeCheckAsync(
                () => ApiClient.DownloadBlobAsync(item.BlobId, myIdentity, ct)).ConfigureAwait(false);
        }
        else if (!string.IsNullOrWhiteSpace(item.InlinePayload))
        {
            ciphertext = SnapBeamCrypto.DecodeBase64(item.InlinePayload, "inline_payload");
        }
        else
        {
            throw new SyncEngineException("missing_payload", $"Missing payload or blob for item {item.ItemId}.");
        }

        byte[] epochKey;
        try
        {
            epochKey = KeyStore.GetEpochKeyData(item.Epoch);
        }
        catch (SnapBeamCryptoException)
        {
            await SyncKeyWrapsAsync(item.Epoch, ct).ConfigureAwait(false);
            epochKey = KeyStore.GetEpochKeyData(item.Epoch);
        }

        var (meta, rawContent) = SnapBeamCrypto.VerifyAndDecryptSyncItem(item, ciphertext, epochKey, senderSignPub);

        string? localFilePath = null;
        if (!isSelf && (item.Kind == ItemKinds.Image || item.Kind == ItemKinds.File || meta.Route == ItemRoutes.Inbox))
        {
            localFilePath = KeyStore.SaveInboxFile(
                rawContent,
                createdAt > 0 ? createdAt : nowMs,
                meta.Filename,
                meta.Mime);
        }

        var effectiveBurn = item.BurnAfterRead || meta.BurnAfterRead;
        var decrypted = new DecryptedItem
        {
            ItemId = item.ItemId,
            VaultId = item.VaultId,
            SenderDeviceId = item.SenderDeviceId,
            SenderName = senderName,
            Epoch = item.Epoch,
            Seq = seq,
            Kind = item.Kind,
            Meta = meta,
            RawContent = rawContent,
            LocalFilePath = localFilePath,
            CreatedAt = createdAt,
            ExpiresAt = item.ExpiresAt,
            BurnAfterRead = effectiveBurn,
            IsOutgoing = isSelf,
        };

        lock (_stateLock)
        {
            _processedItemIds.Add(item.ItemId);
        }
        InsertOrUpdateItem(decrypted);

        // Deliver incoming non-self items to clipboard when auto-sync is enabled
        var cfg = KeyStore.GetStateSnapshot().Config;
        if (!isSelf && cfg.AutoSyncClipboard && _clipboardService is not null)
        {
            if (item.Kind == ItemKinds.Text && meta.Route == ItemRoutes.Clipboard && decrypted.TextContent is not null)
            {
                _clipboardService.WriteText(decrypted.TextContent);
            }
            else if (item.Kind == ItemKinds.Image &&
                     cfg.AutoWriteIncomingImages &&
                     (meta.Route == ItemRoutes.Clipboard || meta.Route == ItemRoutes.Inbox))
            {
                _clipboardService.WriteImage(rawContent, meta.Mime);
            }
        }

        // Burn-after-read: delete from server after receiver successfully decrypts
        if (!isSelf && effectiveBurn)
        {
            lock (_stateLock)
            {
                _burnDeletedItemIds.Add(item.ItemId);
            }
            try
            {
                await ApiClient.DeleteItemAsync(item.ItemId, myIdentity, ct).ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    // Trust & KeyWrap Helpers

    private void MergeTrustedDevices(IReadOnlyList<DeviceInfo> fetched, string vaultId)
    {
        KeyStore.Update(st =>
        {
            var map = st.KnownDevices;
            foreach (var remote in fetched)
            {
                if (map.TryGetValue(remote.DeviceId, out var existing))
                {
                    if (!string.Equals(existing.SignPub, remote.SignPub, StringComparison.Ordinal) ||
                        !string.Equals(existing.KxPub, remote.KxPub, StringComparison.Ordinal))
                    {
                        // Guard against unexpected key mutation on an already-known device
                        continue;
                    }

                    var updated = remote.DeviceCert is null && existing.DeviceCert is not null
                        ? remote with { DeviceCert = existing.DeviceCert }
                        : remote;
                    map[remote.DeviceId] = updated;
                }
                else
                {
                    map[remote.DeviceId] = remote;
                }
            }

            if (st.LocalDeviceCert is not null &&
                (!map.TryGetValue(st.Identity.DeviceId, out var selfRec) || selfRec.DeviceCert is null))
            {
                map[st.Identity.DeviceId] = new DeviceInfo
                {
                    DeviceId = st.Identity.DeviceId,
                    Name = st.Identity.Name,
                    Platform = st.Identity.Platform,
                    Status = st.DeviceStatus ?? DeviceStatuses.Active,
                    SignPub = st.Identity.SignPubB64,
                    KxPub = st.Identity.KxPubB64,
                    SasCode = SnapBeamCrypto.ComputeSas(vaultId, st.Identity.DeviceId, st.Identity.SignPubB64, st.Identity.KxPubB64),
                    CreatedAt = selfRec?.CreatedAt,
                    DeviceCert = st.LocalDeviceCert,
                };
            }
        });
    }

    private void UnwrapAndPersistKeyWraps(IReadOnlyList<KeyWrap> wraps, string vaultId, int serverEpoch)
    {
        var state = KeyStore.GetStateSnapshot();
        var newlyUnwrapped = new Dictionary<int, string>();

        foreach (var wrap in wraps)
        {
            if (!string.Equals(wrap.TargetDeviceId, state.Identity.DeviceId, StringComparison.Ordinal) ||
                !string.Equals(wrap.VaultId, vaultId, StringComparison.Ordinal))
            {
                continue;
            }

            string senderSignPub;
            if (string.Equals(wrap.SenderDeviceId, state.Identity.DeviceId, StringComparison.Ordinal))
            {
                senderSignPub = state.Identity.SignPubB64;
            }
            else
            {
                if (!state.KnownDevices.TryGetValue(wrap.SenderDeviceId, out var sender) ||
                    sender.Status != DeviceStatuses.Active)
                {
                    throw new SyncEngineException("untrusted_device", $"Rejected KeyWrap from untrusted/revoked device: {wrap.SenderDeviceId}");
                }

                if (!VerifyDeviceCertChain(sender.DeviceId, state.KnownDevices, vaultId))
                {
                    throw new SyncEngineException("invalid_device_cert", $"Invalid DeviceCert chain for KeyWrap sender: {sender.DeviceId}");
                }

                senderSignPub = sender.SignPub;
            }

            var epochKey = SnapBeamCrypto.UnwrapEpochKey(wrap, state.Identity.KxPrivB64, senderSignPub);
            newlyUnwrapped[wrap.Epoch] = Convert.ToBase64String(epochKey);
        }

        KeyStore.Update(st =>
        {
            foreach (var (ep, keyB64) in newlyUnwrapped)
            {
                st.EpochKeys[ep.ToString()] = keyB64;
            }
            st.CurrentEpoch = Math.Max(st.CurrentEpoch, serverEpoch);
        });
    }

    private static bool VerifySingleCert(DeviceCert cert, string vaultId, IReadOnlyDictionary<string, DeviceInfo> known)
    {
        if (!string.Equals(cert.VaultId, vaultId, StringComparison.Ordinal))
        {
            return false;
        }
        if (string.Equals(cert.IssuerDeviceId, cert.DeviceId, StringComparison.Ordinal))
        {
            return SnapBeamCrypto.VerifyDeviceCert(cert, cert.SignPub);
        }
        if (!known.TryGetValue(cert.IssuerDeviceId, out var issuer))
        {
            return false;
        }
        if (!VerifyDeviceCertChain(issuer.DeviceId, known, vaultId))
        {
            return false;
        }
        return SnapBeamCrypto.VerifyDeviceCert(cert, issuer.SignPub);
    }

    public static bool VerifyDeviceCertChain(
        string deviceId,
        IReadOnlyDictionary<string, DeviceInfo> devicesMap,
        string vaultId)
    {
        var currentId = deviceId;
        var visited = new HashSet<string>(StringComparer.Ordinal);

        for (var depth = 0; depth < 16; depth++)
        {
            if (!visited.Add(currentId))
            {
                return false;
            }

            if (!devicesMap.TryGetValue(currentId, out var device) || device.DeviceCert is not { } cert)
            {
                return false;
            }

            if (!string.Equals(cert.VaultId, vaultId, StringComparison.Ordinal) ||
                !string.Equals(cert.DeviceId, device.DeviceId, StringComparison.Ordinal) ||
                !string.Equals(cert.Platform, device.Platform, StringComparison.Ordinal) ||
                !string.Equals(cert.SignPub, device.SignPub, StringComparison.Ordinal) ||
                !string.Equals(cert.KxPub, device.KxPub, StringComparison.Ordinal))
            {
                return false;
            }

            if (string.Equals(cert.IssuerDeviceId, cert.DeviceId, StringComparison.Ordinal))
            {
                return SnapBeamCrypto.VerifyDeviceCert(cert, cert.SignPub);
            }

            if (!devicesMap.TryGetValue(cert.IssuerDeviceId, out var issuer))
            {
                return false;
            }

            if (!SnapBeamCrypto.VerifyDeviceCert(cert, issuer.SignPub))
            {
                return false;
            }

            currentId = issuer.DeviceId;
        }

        return false;
    }

    private void InsertOrUpdateItem(DecryptedItem item)
    {
        lock (_stateLock)
        {
            var idx = _items.FindIndex(i => i.ItemId == item.ItemId);
            if (idx >= 0)
            {
                _items[idx] = item;
            }
            else
            {
                _items.Insert(0, item);
                if (_items.Count > MaxHistoryItems)
                {
                    _items.RemoveRange(MaxHistoryItems, _items.Count - MaxHistoryItems);
                }
            }
        }
        RaiseItemsChanged();
    }

    private async Task<T> WithRevokeCheckAsync<T>(Func<Task<T>> operation)
    {
        try
        {
            return await operation().ConfigureAwait(false);
        }
        catch (SnapBeamApiException ex) when (ex.IsDeviceRevoked)
        {
            KeyStore.Update(st => st.DeviceStatus = DeviceStatuses.Revoked);
            Stop();
            LastError = "Current device has been revoked.";
            RaiseStateChanged();
            throw new SyncEngineException("device_revoked", "Current device has been revoked.");
        }
    }

    private static string? ExtractRevokedDeviceId(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        foreach (var propName in new[] { "target_device_id", "revoked_device_id", "device_id" })
        {
            if (payload.TryGetProperty(propName, out var prop) && prop.ValueKind == JsonValueKind.String)
            {
                return prop.GetString();
            }
        }
        return null;
    }

    private static string InferMimeType(string filename)
    {
        var ext = Path.GetExtension(filename).TrimStart('.').ToLowerInvariant();
        return ext switch
        {
            "png" => "image/png",
            "jpg" or "jpeg" => "image/jpeg",
            "tiff" or "tif" => "image/tiff",
            "gif" => "image/gif",
            "webp" => "image/webp",
            "bmp" => "image/bmp",
            "heic" => "image/heic",
            "txt" or "md" or "log" or "cs" or "json" or "xml" or "yaml" or "yml" => "text/plain; charset=utf-8",
            "pdf" => "application/pdf",
            "zip" => "application/zip",
            _ => "application/octet-stream",
        };
    }

    private void StopPendingPolling()
    {
        CancellationTokenSource? cts;
        lock (_stateLock)
        {
            cts = _pollingCts;
            _pollingCts = null;
        }

        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    private void HandleError(Exception ex)
    {
        if (ex is OperationCanceledException) return;
        LastError = ex.Message;
    }

    private void RaiseStateChanged() => StateChanged?.Invoke();
    private void RaiseItemsChanged() => ItemsChanged?.Invoke();
    private void RaiseDevicesChanged() => DevicesChanged?.Invoke();

    public void Dispose()
    {
        if (_clipboardService is not null)
        {
            _clipboardService.ClipboardChanged -= OnLocalClipboardChanged;
        }
        Stop();
        _wsClient.Dispose();
        ApiClient.Dispose();
        _syncGate.Dispose();
    }
}
