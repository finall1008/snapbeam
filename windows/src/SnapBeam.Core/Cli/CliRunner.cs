using SnapBeam.Core.Models;
using SnapBeam.Core.Network;
using SnapBeam.Core.Storage;
using SnapBeam.Core.Sync;

namespace SnapBeam.Core.Cli;

public static class CliRunner
{
    private static readonly HashSet<string> CliFlags = new(StringComparer.Ordinal)
    {
        "--smoke-test",
        "--headless",
        "--bootstrap",
        "--create-pairing",
        "--register",
        "--wait-approval",
        "--devices",
        "--approve",
        "--send-text",
        "--sync",
    };

    public static bool HasCliFlags(string[] args) => args.Any(a => CliFlags.Contains(a));

    public static async Task<int> RunAsync(string[] args)
    {
        var parsed = ParseArguments(args);

        var smokeUrl = parsed.SmokeTestUrl ??
            (parsed.IsHeadless && !string.IsNullOrWhiteSpace(parsed.ServerUrl) && !parsed.IsBootstrap
                ? parsed.ServerUrl
                : null);

        if (!string.IsNullOrWhiteSpace(smokeUrl))
        {
            return await RunSmokeTestAsync(smokeUrl, parsed.DataDir, parsed.BootstrapToken).ConfigureAwait(false);
        }

        if (parsed.IsBootstrap)
        {
            return await RunBootstrapAsync(parsed.ServerUrl, parsed.DataDir, parsed.BootstrapToken).ConfigureAwait(false);
        }

        if (parsed.IsCreatePairing)
        {
            return await RunCreatePairingAsync(parsed.ServerUrl, parsed.DataDir, parsed.TtlSeconds ?? 300).ConfigureAwait(false);
        }

        if (!string.IsNullOrWhiteSpace(parsed.RegisterPairCode))
        {
            return await RunRegisterAsync(parsed.RegisterPairCode, parsed.ServerUrl, parsed.DataDir, parsed.Platform).ConfigureAwait(false);
        }

        if (parsed.IsWaitApproval)
        {
            return await RunWaitApprovalAsync(parsed.ServerUrl, parsed.DataDir, parsed.TtlSeconds ?? 60).ConfigureAwait(false);
        }

        if (parsed.IsDevices)
        {
            return await RunDevicesAsync(parsed.ServerUrl, parsed.DataDir).ConfigureAwait(false);
        }

        if (!string.IsNullOrWhiteSpace(parsed.ApproveDeviceId))
        {
            return await RunApproveAsync(parsed.ApproveDeviceId, parsed.ServerUrl, parsed.DataDir).ConfigureAwait(false);
        }

        if (parsed.SendText is not null)
        {
            return await RunSendTextAsync(parsed.SendText, parsed.BurnAfterRead, parsed.ServerUrl, parsed.DataDir).ConfigureAwait(false);
        }

        if (parsed.IsSync)
        {
            return await RunSyncAsync(parsed.ServerUrl, parsed.DataDir).ConfigureAwait(false);
        }

        return await RunHeadlessCheckAsync(parsed.DataDir, parsed.ServerUrl).ConfigureAwait(false);
    }

    private sealed class ParsedArgs
    {
        public string? SmokeTestUrl;
        public string? ServerUrl;
        public string? DataDir;
        public string? BootstrapToken;
        public int? TtlSeconds;
        public string? ApproveDeviceId;
        public string? RegisterPairCode;
        public string? Platform;
        public string? SendText;
        public bool BurnAfterRead;
        public bool IsHeadless;
        public bool IsBootstrap;
        public bool IsCreatePairing;
        public bool IsWaitApproval;
        public bool IsDevices;
        public bool IsSync;
    }

    private static ParsedArgs ParseArguments(string[] args)
    {
        var result = new ParsedArgs();
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--smoke-test":
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        result.SmokeTestUrl = args[++i];
                    }
                    break;
                case "--server":
                    if (i + 1 < args.Length) result.ServerUrl = args[++i];
                    break;
                case "--data-dir":
                    if (i + 1 < args.Length) result.DataDir = args[++i];
                    break;
                case "--bootstrap-token":
                    if (i + 1 < args.Length) result.BootstrapToken = args[++i];
                    break;
                case "--ttl":
                    if (i + 1 < args.Length && int.TryParse(args[i + 1], out var ttl))
                    {
                        result.TtlSeconds = ttl;
                        i++;
                    }
                    break;
                case "--bootstrap":
                    result.IsBootstrap = true;
                    break;
                case "--create-pairing":
                    result.IsCreatePairing = true;
                    break;
                case "--register":
                    if (i + 1 < args.Length) result.RegisterPairCode = args[++i];
                    break;
                case "--platform":
                    if (i + 1 < args.Length) result.Platform = args[++i];
                    break;
                case "--wait-approval":
                    result.IsWaitApproval = true;
                    break;
                case "--devices":
                    result.IsDevices = true;
                    break;
                case "--approve":
                    if (i + 1 < args.Length) result.ApproveDeviceId = args[++i];
                    break;
                case "--send-text":
                    if (i + 1 < args.Length) result.SendText = args[++i];
                    break;
                case "--burn":
                    result.BurnAfterRead = true;
                    break;
                case "--sync":
                    result.IsSync = true;
                    break;
                case "--headless":
                    result.IsHeadless = true;
                    break;
            }
        }
        return result;
    }

    private static (KeyStore Store, SyncEngine Engine) MakeEngine(string? dataDir, string? serverUrl)
    {
        var store = new KeyStore(directoryPath: dataDir);
        if (!string.IsNullOrWhiteSpace(serverUrl))
        {
            store.Update(st => st.Config.ServerUrl = SnapBeamApiClient.NormalizeBaseUrl(serverUrl));
        }
        return (store, new SyncEngine(store));
    }

    private static async Task<int> RunBootstrapAsync(string? serverUrl, string? dataDir, string? bootstrapToken)
    {
        try
        {
            var (store, engine) = MakeEngine(dataDir, serverUrl);
            using (engine)
            {
                await engine.BootstrapVaultAsync(bootstrapToken: bootstrapToken, startSync: false).ConfigureAwait(false);
                var st = store.GetStateSnapshot();
                Console.WriteLine($"vault_id={st.VaultId} device_id={st.Identity.DeviceId} current_epoch={st.CurrentEpoch} server={st.Config.ServerUrl}");
                return 0;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam bootstrap] ERROR: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunCreatePairingAsync(string? serverUrl, string? dataDir, int ttlSeconds)
    {
        try
        {
            var (_, engine) = MakeEngine(dataDir, serverUrl);
            using (engine)
            {
                var pairing = await engine.CreatePairingAsync(ttlSeconds).ConfigureAwait(false);
                Console.WriteLine($"pair_code={pairing.PairCode} vault_id={pairing.VaultId} expires_at={pairing.ExpiresAt}");
                return 0;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam create-pairing] ERROR: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunRegisterAsync(string pairCode, string? serverUrl, string? dataDir, string? platform)
    {
        try
        {
            var (store, engine) = MakeEngine(dataDir, serverUrl);
            using (engine)
            {
                if (!string.IsNullOrWhiteSpace(platform))
                {
                    engine.UpdateUnjoinedPlatform(platform.Trim());
                }
                var reg = await engine.RegisterWithPairCodeAsync(pairCode).ConfigureAwait(false);
                Console.WriteLine($"registered vault_id={reg.VaultId} device_id={reg.DeviceId} platform={store.Identity.Platform} status={reg.Status} sas_code={reg.SasCode}");
                return 0;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam register] ERROR: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunWaitApprovalAsync(string? serverUrl, string? dataDir, int timeoutSeconds)
    {
        try
        {
            var (store, engine) = MakeEngine(dataDir, serverUrl);
            using (engine)
            {
                await engine.WaitForApprovalAsync(
                    timeout: TimeSpan.FromSeconds(Math.Max(5, timeoutSeconds)),
                    pollInterval: TimeSpan.FromMilliseconds(500),
                    startSync: false).ConfigureAwait(false);
                var st = store.GetStateSnapshot();
                Console.WriteLine($"activated vault_id={st.VaultId} device_id={st.Identity.DeviceId} status={st.DeviceStatus} current_epoch={st.CurrentEpoch}");
                return 0;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam wait-approval] ERROR: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunDevicesAsync(string? serverUrl, string? dataDir)
    {
        try
        {
            var (_, engine) = MakeEngine(dataDir, serverUrl);
            using (engine)
            {
                var list = await engine.RefreshDevicesAsync().ConfigureAwait(false);
                foreach (var dev in list)
                {
                    var sas = engine.ComputeSas(dev) ?? dev.SasCode ?? string.Empty;
                    Console.WriteLine($"device_id={dev.DeviceId} name={dev.Name} platform={dev.Platform} status={dev.Status} sas={sas}");
                }
                return 0;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam devices] ERROR: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunApproveAsync(string deviceId, string? serverUrl, string? dataDir)
    {
        try
        {
            var (_, engine) = MakeEngine(dataDir, serverUrl);
            using (engine)
            {
                await engine.ApproveDeviceAsync(deviceId).ConfigureAwait(false);
                Console.WriteLine($"approved device_id={deviceId} current_epoch={engine.CurrentEpoch}");
                return 0;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam approve] ERROR: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunSendTextAsync(string text, bool burnAfterRead, string? serverUrl, string? dataDir)
    {
        try
        {
            var (_, engine) = MakeEngine(dataDir, serverUrl);
            using (engine)
            {
                var item = await engine.SendTextAsync(text, route: ItemRoutes.Clipboard, burnAfterRead: burnAfterRead)
                    .ConfigureAwait(false);
                Console.WriteLine($"sent item_id={item.ItemId} seq={item.Seq} epoch={item.Epoch} burn={item.BurnAfterRead}");
                return 0;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam send-text] ERROR: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunSyncAsync(string? serverUrl, string? dataDir)
    {
        try
        {
            var (_, engine) = MakeEngine(dataDir, serverUrl);
            using (engine)
            {
                await engine.RefreshMyStatusAndKeysAsync().ConfigureAwait(false);
                await engine.SyncEventsAsync().ConfigureAwait(false);
                var items = engine.GetItems();
                Console.WriteLine($"synced items={items.Count} epoch={engine.CurrentEpoch}");
                foreach (var item in items)
                {
                    var preview = item.TextContent ?? item.LocalFilePath ?? $"<{item.RawContent.Length} bytes>";
                    Console.WriteLine($"item_id={item.ItemId} seq={item.Seq} sender={item.SenderName} kind={item.Kind} text={preview}");
                }
                return 0;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam sync] ERROR: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunHeadlessCheckAsync(string? dataDir, string? serverUrl)
    {
        try
        {
            var (store, engine) = MakeEngine(dataDir, serverUrl);
            using (engine)
            {
                var st = store.GetStateSnapshot();
                var effectiveServer = string.IsNullOrWhiteSpace(serverUrl) ? st.Config.ServerUrl : serverUrl;
                Console.WriteLine(
                    $"[SnapBeam headless] device_id={st.Identity.DeviceId} vault_id={st.VaultId ?? "none"} status={st.DeviceStatus ?? "uninitialized"} epoch={st.CurrentEpoch} server={effectiveServer}");
                if (!string.IsNullOrWhiteSpace(serverUrl))
                {
                    using var api = new SnapBeamApiClient(serverUrl);
                    var health = await api.HealthzAsync().ConfigureAwait(false);
                    Console.WriteLine($"[SnapBeam headless] healthz status={health.Status} version={health.Version}");
                }
                return 0;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam headless] ERROR: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunSmokeTestAsync(string serverUrl, string? dataDir, string? bootstrapToken)
    {
        var cleanupTemp = string.IsNullOrWhiteSpace(dataDir);
        var baseDir = cleanupTemp
            ? Path.Combine(Path.GetTempPath(), $"snapbeam-smoke-{Guid.NewGuid():N}")
            : dataDir!;

        try
        {
            Directory.CreateDirectory(baseDir);
            var aliceDir = Path.Combine(baseDir, "alice");
            var bobDir = Path.Combine(baseDir, "bob");

            var aliceStore = new KeyStore(aliceDir, "Smoke-Win-A");
            var bobStore = new KeyStore(bobDir, "Smoke-Win-B");
            aliceStore.Update(st => st.Config.ServerUrl = serverUrl);
            bobStore.Update(st => st.Config.ServerUrl = serverUrl);

            using var alice = new SyncEngine(aliceStore);
            using var bob = new SyncEngine(bobStore);

            Console.WriteLine($"[1/9] Checking /healthz on {serverUrl}...");
            var health = await alice.ApiClient.HealthzAsync().ConfigureAwait(false);
            if (!string.Equals(health.Status, "ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Unexpected health status: {health.Status}");
            }

            Console.WriteLine("[2/9] Bootstrapping vault on Device A...");
            await alice.BootstrapVaultAsync(bootstrapToken: bootstrapToken, startSync: true).ConfigureAwait(false);
            if (alice.DeviceStatus != DeviceStatuses.Active || string.IsNullOrWhiteSpace(alice.VaultId))
            {
                throw new InvalidOperationException("Bootstrap failed.");
            }
            Console.WriteLine($"      vault_id={alice.VaultId} epoch={alice.CurrentEpoch}");

            Console.WriteLine("[3/9] Creating pairing code on Device A...");
            var pairing = await alice.CreatePairingAsync(300).ConfigureAwait(false);
            Console.WriteLine($"      pair_code={pairing.PairCode}");

            Console.WriteLine("[4/9] Registering Device B with pair code...");
            var reg = await bob.RegisterWithPairCodeAsync(pairing.PairCode).ConfigureAwait(false);
            Console.WriteLine($"      bob_device_id={reg.DeviceId} sas_code={reg.SasCode}");

            Console.WriteLine("[5/9] Verifying pending device & SAS match on Device A...");
            var devices = await alice.RefreshDevicesAsync().ConfigureAwait(false);
            var pendingBob = devices.FirstOrDefault(d => d.DeviceId == bob.Identity.DeviceId && d.Status == DeviceStatuses.Pending)
                ?? throw new InvalidOperationException("Device B not found in pending devices.");
            var aliceSas = alice.ComputeSas(pendingBob);
            if (!string.Equals(aliceSas, reg.SasCode, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"SAS mismatch: alice={aliceSas} bob={reg.SasCode}");
            }

            Console.WriteLine("[6/9] Approving Device B...");
            await alice.ApproveDeviceAsync(bob.Identity.DeviceId).ConfigureAwait(false);

            Console.WriteLine("[7/9] Polling approval & unwrapping EpochKey on Device B...");
            await bob.WaitForApprovalAsync(TimeSpan.FromSeconds(15), TimeSpan.FromMilliseconds(300), startSync: true)
                .ConfigureAwait(false);
            var aliceKey1 = aliceStore.GetEpochKeyData(1);
            var bobKey1 = bobStore.GetEpochKeyData(1);
            if (!aliceKey1.SequenceEqual(bobKey1))
            {
                throw new InvalidOperationException("Unwrapped EpochKey mismatch.");
            }

            Console.WriteLine("[8/9] Testing E2EE text + >64KB blob image + burn_after_read sync...");
            var expectedText = $"SnapBeam Smoke Text {Guid.NewGuid():D}";
            var sentText = await alice.SendTextAsync(expectedText, route: ItemRoutes.Clipboard).ConfigureAwait(false);
            await bob.SyncEventsAsync().ConfigureAwait(false);
            var recvText = bob.GetItems().FirstOrDefault(i => i.ItemId == sentText.ItemId);
            if (recvText is null || recvText.TextContent != expectedText)
            {
                throw new InvalidOperationException("Device B failed to receive/decrypt text item.");
            }

            var largeBytes = new byte[80_000];
            for (var i = 0; i < largeBytes.Length; i++)
            {
                largeBytes[i] = (byte)((i * 31 + 7) & 0xff);
            }
            var sentImage = await bob.SendImageAsync(largeBytes, "smoke_large.png", "image/png", route: ItemRoutes.Inbox)
                .ConfigureAwait(false);
            await alice.SyncEventsAsync().ConfigureAwait(false);
            var recvImage = alice.GetItems().FirstOrDefault(i => i.ItemId == sentImage.ItemId);
            if (recvImage is null || !recvImage.RawContent.SequenceEqual(largeBytes) ||
                string.IsNullOrWhiteSpace(recvImage.LocalFilePath) || !File.Exists(recvImage.LocalFilePath))
            {
                throw new InvalidOperationException("Device A failed to receive/decrypt large blob image to inbox.");
            }

            var burnText = await alice.SendTextAsync("burn-secret", route: ItemRoutes.Clipboard, burnAfterRead: true)
                .ConfigureAwait(false);
            await bob.SyncEventsAsync().ConfigureAwait(false);
            if (!bob.GetItems().Any(i => i.ItemId == burnText.ItemId))
            {
                throw new InvalidOperationException("Device B failed to receive burn_after_read item.");
            }

            Console.WriteLine("[9/9] Revoking Device B & rotating epoch to 2...");
            await alice.RevokeDeviceAsync(bob.Identity.DeviceId).ConfigureAwait(false);
            if (alice.CurrentEpoch != 2)
            {
                throw new InvalidOperationException($"Expected epoch 2 after revoke, got {alice.CurrentEpoch}.");
            }

            var revokedRejected = false;
            try
            {
                await bob.SendTextAsync("should fail after revoke").ConfigureAwait(false);
            }
            catch (SyncEngineException ex) when (ex.ErrorCode == "device_revoked")
            {
                revokedRejected = true;
            }
            if (!revokedRejected)
            {
                throw new InvalidOperationException("Revoked Device B unexpectedly succeeded in sending item.");
            }

            var postRevokeText = await alice.SendTextAsync("epoch-2-secret", route: ItemRoutes.Clipboard)
                .ConfigureAwait(false);
            if (postRevokeText.Epoch != 2)
            {
                throw new InvalidOperationException("Post-revoke item did not use epoch 2.");
            }

            alice.Stop();
            bob.Stop();
            Console.WriteLine("[SnapBeam SmokeTest] ALL 9 CHECKS PASSED!");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SnapBeam SmokeTest] FAILED: {ex.Message}");
            return 1;
        }
        finally
        {
            if (cleanupTemp && Directory.Exists(baseDir))
            {
                try { Directory.Delete(baseDir, recursive: true); } catch { }
            }
        }
    }
}
