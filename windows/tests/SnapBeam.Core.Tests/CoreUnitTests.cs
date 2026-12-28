using System.Net;
using System.Text;
using System.Text.Json;
using SnapBeam.Core.Crypto;
using SnapBeam.Core.Models;
using SnapBeam.Core.Network;
using SnapBeam.Core.Storage;
using SnapBeam.Core.Sync;
using Xunit;

namespace SnapBeam.Core.Tests;

public sealed class CoreUnitTests
{
    private static string MakeTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"snapbeam-win-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public void KeyStore_PersistsStateAndSanitizesInboxFilenames()
    {
        var dir = MakeTempDir();
        try
        {
            var store = new KeyStore(dir, "UnitTest-Win");
            Assert.True(File.Exists(store.IdentityFilePath));
            Assert.Equal(DevicePlatforms.Windows, store.Identity.Platform);

            var origId = store.Identity.DeviceId;
            store.Update(st =>
            {
                st.VaultId = "vault-123";
                st.DeviceStatus = DeviceStatuses.Active;
                st.CurrentEpoch = 2;
                st.EpochKeys["1"] = "a2V5MQ==";
                st.EpochKeys["2"] = "a2V5Mg==";
                st.LastSeq = 42;
                st.Config.ServerUrl = "http://127.0.0.1:9090";
                st.Config.AutoSyncClipboard = false;
                st.Config.DefaultTtlHours = 48;
            });

            var reloaded = new KeyStore(dir);
            var st = reloaded.GetStateSnapshot();
            Assert.Equal(origId, st.Identity.DeviceId);
            Assert.Equal("vault-123", st.VaultId);
            Assert.Equal(DeviceStatuses.Active, st.DeviceStatus);
            Assert.Equal(2, st.CurrentEpoch);
            Assert.Equal("a2V5MQ==", st.EpochKeys["1"]);
            Assert.Equal("a2V5Mg==", st.EpochKeys["2"]);
            Assert.Equal(42, st.LastSeq);
            Assert.Equal("http://127.0.0.1:9090", st.Config.ServerUrl);
            Assert.False(st.Config.AutoSyncClipboard);
            Assert.Equal(48, st.Config.DefaultTtlHours);

            var payload = Encoding.UTF8.GetBytes("fake png bytes");
            var saved = reloaded.SaveInboxFile(payload, 1797414100000, "../../etc/passwd?evil=1.png", "image/png");
            Assert.StartsWith(reloaded.InboxDirectoryPath, saved, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("..", Path.GetFileName(saved));
            Assert.Equal(payload, File.ReadAllBytes(saved));

            Assert.Equal("_CON.png", KeyStore.SanitizeFilename("CON.png", "image/png"));
            Assert.Equal("image.png", KeyStore.SanitizeFilename("...", "image/png"));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void BlobThresholdAndTamperRejection_WorksCorrectly()
    {
        var alice = SnapBeamCrypto.GenerateIdentity("Alice");
        var bob = SnapBeamCrypto.GenerateIdentity("Bob");
        var epochKey = SnapBeamCrypto.GenerateSymmetricKey();
        var vaultId = Guid.NewGuid().ToString("D").ToLowerInvariant();

        var largeData = new byte[70_000];
        Array.Fill(largeData, (byte)0x41);

        var bundle = SnapBeamCrypto.EncryptAndSignSyncItem(
            vaultId,
            alice,
            1,
            epochKey,
            ItemKinds.File,
            largeData,
            "application/octet-stream",
            "large.bin",
            route: ItemRoutes.Inbox,
            expiresAt: DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 3_600_000);

        Assert.True(bundle.IsBlobUploadRequired);
        Assert.False(string.IsNullOrWhiteSpace(bundle.Item.BlobId));
        Assert.Equal(bundle.Ciphertext.Length, bundle.Item.BlobSize);
        Assert.Equal(string.Empty, bundle.Item.InlinePayload);

        var (_, dec) = SnapBeamCrypto.VerifyAndDecryptSyncItem(bundle.Item, bundle.Ciphertext, epochKey, alice.SignPubB64);
        Assert.Equal(largeData, dec);

        // Wrong sender pubkey fails signature check
        Assert.Throws<SnapBeamCryptoException>(() =>
            SnapBeamCrypto.VerifyAndDecryptSyncItem(bundle.Item, bundle.Ciphertext, epochKey, bob.SignPubB64));

        // Tampered ciphertext fails hash/GCM check
        var tampered = (byte[])bundle.Ciphertext.Clone();
        tampered[0] ^= 0xff;
        Assert.Throws<SnapBeamCryptoException>(() =>
            SnapBeamCrypto.VerifyAndDecryptSyncItem(bundle.Item, tampered, epochKey, alice.SignPubB64));

        // Wrong epoch key fails GCM check
        var wrongKey = SnapBeamCrypto.GenerateSymmetricKey();
        Assert.Throws<SnapBeamCryptoException>(() =>
            SnapBeamCrypto.VerifyAndDecryptSyncItem(bundle.Item, bundle.Ciphertext, wrongKey, alice.SignPubB64));
    }

    [Fact]
    public void DeviceCertChainVerification_AcceptsValidAndRejectsForged()
    {
        const string vaultId = "vault-chain";
        var root = SnapBeamCrypto.GenerateIdentity("Root", platform: DevicePlatforms.Windows);
        var child = SnapBeamCrypto.GenerateIdentity("Child", platform: DevicePlatforms.Android);
        var rogue = SnapBeamCrypto.GenerateIdentity("Rogue", platform: DevicePlatforms.Cli);

        var rootCert = SnapBeamCrypto.SignDeviceCert(vaultId, root.DeviceId, root.Platform, root.SignPubB64, root.KxPubB64, root, 1000);
        var childCert = SnapBeamCrypto.SignDeviceCert(vaultId, child.DeviceId, child.Platform, child.SignPubB64, child.KxPubB64, root, 2000);
        var rogueSelfCert = SnapBeamCrypto.SignDeviceCert(vaultId, rogue.DeviceId, rogue.Platform, rogue.SignPubB64, rogue.KxPubB64, rogue, 3000);
        var forgedCert = rogueSelfCert with { IssuerDeviceId = root.DeviceId };

        var map = new Dictionary<string, DeviceInfo>
        {
            [root.DeviceId] = new DeviceInfo
            {
                DeviceId = root.DeviceId, Name = root.Name, Platform = root.Platform, Status = DeviceStatuses.Active,
                SignPub = root.SignPubB64, KxPub = root.KxPubB64, DeviceCert = rootCert,
            },
            [child.DeviceId] = new DeviceInfo
            {
                DeviceId = child.DeviceId, Name = child.Name, Platform = child.Platform, Status = DeviceStatuses.Active,
                SignPub = child.SignPubB64, KxPub = child.KxPubB64, DeviceCert = childCert,
            },
            [rogue.DeviceId] = new DeviceInfo
            {
                DeviceId = rogue.DeviceId, Name = rogue.Name, Platform = rogue.Platform, Status = DeviceStatuses.Active,
                SignPub = rogue.SignPubB64, KxPub = rogue.KxPubB64, DeviceCert = forgedCert,
            },
        };

        Assert.True(SyncEngine.VerifyDeviceCertChain(root.DeviceId, map, vaultId));
        Assert.True(SyncEngine.VerifyDeviceCertChain(child.DeviceId, map, vaultId));
        Assert.False(SyncEngine.VerifyDeviceCertChain(rogue.DeviceId, map, vaultId));
    }

    [Fact]
    public async Task SyncEngine_FullEndToEndLifecycle_BootstrapPairSyncBlobBurnRevoke()
    {
        var dirA = MakeTempDir();
        var dirB = MakeTempDir();
        try
        {
            var storeA = new KeyStore(dirA, "Windows-PC-A");
            var storeB = new KeyStore(dirB, "Windows-PC-B");

            var mockServer = new InMemoryMockServer();
            using var httpClient = new HttpClient(mockServer);
            const string baseUrl = "http://mock.snapbeam.local";

            using var engineA = new SyncEngine(storeA, new SnapBeamApiClient(baseUrl, httpClient));
            using var engineB = new SyncEngine(storeB, new SnapBeamApiClient(baseUrl, httpClient));
            var clipB = new FakeClipboardService();
            engineB.AttachClipboardService(clipB);

            // 1. Health & Bootstrap
            var health = await engineA.ApiClient.HealthzAsync();
            Assert.Equal("ok", health.Status);

            await engineA.BootstrapVaultAsync(startSync: false);
            Assert.Equal(DeviceStatuses.Active, engineA.DeviceStatus);
            Assert.Equal(1, engineA.CurrentEpoch);

            // 2. Pair & Register & Verify SAS & Approve
            var pairing = await engineA.CreatePairingAsync();
            var reg = await engineB.RegisterWithPairCodeAsync(pairing.PairCode);
            Assert.Equal(DeviceStatuses.Pending, reg.Status);

            var devs = await engineA.RefreshDevicesAsync();
            var pendingB = Assert.Single(devs, d => d.DeviceId == storeB.Identity.DeviceId);
            Assert.Equal(reg.SasCode, engineA.ComputeSas(pendingB));

            await engineA.ApproveDeviceAsync(storeB.Identity.DeviceId);
            await engineB.WaitForApprovalAsync(TimeSpan.FromSeconds(5), TimeSpan.FromMilliseconds(20), startSync: false);
            Assert.Equal(DeviceStatuses.Active, engineB.DeviceStatus);
            Assert.Equal(storeA.GetEpochKeyData(1), storeB.GetEpochKeyData(1));

            // 3. Text sync + incoming clipboard delivery
            var sentText = await engineA.SendTextAsync("你好 SnapBeam WinUI 3!", route: ItemRoutes.Clipboard);
            await engineB.SyncEventsAsync();
            var recvText = Assert.Single(engineB.GetItems(), i => i.ItemId == sentText.ItemId);
            Assert.Equal("你好 SnapBeam WinUI 3!", recvText.TextContent);
            Assert.Equal("你好 SnapBeam WinUI 3!", clipB.LastWrittenText);

            // 4. Large >64KB image blob upload/download + inbox save + clipboard image delivery
            var largeImage = new byte[80_000];
            largeImage[0] = 0x89; largeImage[1] = 0x50; largeImage[2] = 0x4E; largeImage[3] = 0x47;
            for (var i = 4; i < largeImage.Length; i++) largeImage[i] = (byte)(i & 0xff);

            var sentImg = await engineA.SendImageAsync(largeImage, "shot.png", "image/png", route: ItemRoutes.Inbox);
            await engineB.SyncEventsAsync();
            var recvImg = Assert.Single(engineB.GetItems(), i => i.ItemId == sentImg.ItemId);
            Assert.Equal(largeImage, recvImg.RawContent);
            Assert.NotNull(recvImg.LocalFilePath);
            Assert.True(File.Exists(recvImg.LocalFilePath));
            Assert.Equal(largeImage, clipB.LastWrittenImage);

            // 5. Burn-after-read deletes on server after receiver decrypts
            var burnItem = await engineA.SendTextAsync("secret-burn", route: ItemRoutes.Clipboard, burnAfterRead: true);
            await engineB.SyncEventsAsync();
            Assert.Contains(engineB.GetItems(), i => i.ItemId == burnItem.ItemId && i.TextContent == "secret-burn");
            Assert.Contains(burnItem.ItemId, mockServer.DeletedItemIds);

            // 6. Revoke B -> epoch 2 rotation -> B gets device_revoked -> forged B item rejected by A
            await engineA.RevokeDeviceAsync(storeB.Identity.DeviceId);
            Assert.Equal(2, engineA.CurrentEpoch);

            var ex = await Assert.ThrowsAsync<SyncEngineException>(() => engineB.SendTextAsync("after-revoke"));
            Assert.Equal("device_revoked", ex.ErrorCode);
            Assert.Equal(DeviceStatuses.Revoked, engineB.DeviceStatus);

            var key1 = storeB.GetEpochKeyData(1);
            var forged = SnapBeamCrypto.EncryptAndSignSyncItem(
                engineA.VaultId!,
                storeB.Identity,
                1,
                key1,
                ItemKinds.Text,
                Encoding.UTF8.GetBytes("forged-from-revoked"),
                "text/plain; charset=utf-8",
                route: ItemRoutes.Clipboard,
                expiresAt: DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 3_600_000);
            mockServer.InjectItem(forged.Item);

            await engineA.SyncEventsAsync();
            Assert.DoesNotContain(engineA.GetItems(), i => i.ItemId == forged.Item.ItemId);
        }
        finally
        {
            try { Directory.Delete(dirA, true); } catch { }
            try { Directory.Delete(dirB, true); } catch { }
        }
    }

    private sealed class FakeClipboardService : IClipboardService
    {
        public event Action<ClipboardContent>? ClipboardChanged;
        public bool IsMonitoring { get; private set; }
        public string? LastWrittenText { get; private set; }
        public byte[]? LastWrittenImage { get; private set; }
        private readonly HashSet<string> _suppressed = new(StringComparer.Ordinal);

        public void Start() => IsMonitoring = true;
        public void Stop() => IsMonitoring = false;
        public ClipboardContent? ReadCurrentContent(bool respectSuppression = false, bool ignoreSensitiveMarkers = false) => null;

        public void WriteText(string text)
        {
            LastWrittenText = text;
            _suppressed.Add(SnapBeamCrypto.Sha256Hex(Encoding.UTF8.GetBytes(text)));
        }

        public void WriteImage(byte[] imageBytes, string mime = "image/png")
        {
            LastWrittenImage = imageBytes;
            _suppressed.Add(SnapBeamCrypto.Sha256Hex(imageBytes));
        }

        public void SuppressHash(string sha256Hex) => _suppressed.Add(sha256Hex);
        public bool IsHashSuppressed(string sha256Hex) => _suppressed.Contains(sha256Hex);
        public void Trigger(ClipboardContent c) => ClipboardChanged?.Invoke(c);
        public void Dispose() { }
    }

    private sealed class InMemoryMockServer : HttpMessageHandler
    {
        private readonly object _lock = new();
        private string _vaultId = "";
        private int _currentEpoch = 1;
        private long _seq;
        private readonly Dictionary<string, DeviceInfo> _devices = new();
        private readonly List<KeyWrap> _wraps = [];
        private readonly Dictionary<string, byte[]> _blobs = new();
        private readonly List<SyncEvent> _events = [];
        public HashSet<string> DeletedItemIds { get; } = new();

        public void InjectItem(SyncItem item)
        {
            lock (_lock)
            {
                _seq++;
                var payload = JsonSerializer.SerializeToElement(item, SnapBeamJson.WireOptions);
                _events.Add(new SyncEvent
                {
                    Seq = _seq,
                    Type = SyncEventTypes.ItemCreated,
                    VaultId = _vaultId,
                    CreatedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    Payload = payload,
                });
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var bodyBytes = request.Content is not null
                ? await request.Content.ReadAsByteArrayAsync(cancellationToken)
                : [];

            lock (_lock)
            {
                var uri = request.RequestUri!;
                var path = uri.AbsolutePath;
                var method = request.Method.Method.ToUpperInvariant();

                if (path == "/healthz" && method == "GET")
                {
                    return JsonResp(HttpStatusCode.OK, new HealthResponse { Status = "ok", Version = "v1" });
                }

                if (path == "/v1/vaults/bootstrap" && method == "POST")
                {
                    var req = JsonSerializer.Deserialize<BootstrapRequest>(bodyBytes, SnapBeamJson.WireOptions)!;
                    Assert.Equal(DevicePlatforms.Windows, req.Device.Platform);
                    Assert.True(SnapBeamCrypto.VerifyDeviceCert(req.DeviceCert, req.Device.SignPub));
                    _vaultId = req.VaultId;
                    _currentEpoch = 1;
                    _devices[req.Device.DeviceId] = new DeviceInfo
                    {
                        DeviceId = req.Device.DeviceId,
                        Name = req.Device.Name,
                        Platform = req.Device.Platform,
                        Status = DeviceStatuses.Active,
                        SignPub = req.Device.SignPub,
                        KxPub = req.Device.KxPub,
                        DeviceCert = req.DeviceCert,
                        CreatedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    };
                    _wraps.Add(req.KeyWrap);
                    return JsonResp(HttpStatusCode.Created, new BootstrapResponse
                    {
                        VaultId = _vaultId, DeviceId = req.Device.DeviceId, CurrentEpoch = 1,
                    });
                }

                if (path == "/v1/devices/register" && method == "POST")
                {
                    var req = JsonSerializer.Deserialize<RegisterDeviceRequest>(bodyBytes, SnapBeamJson.WireOptions)!;
                    Assert.True(SnapBeamCrypto.VerifyRegisterRequest(req));
                    var sas = SnapBeamCrypto.ComputeSas(_vaultId, req.DeviceId, req.SignPub, req.KxPub);
                    _devices[req.DeviceId] = new DeviceInfo
                    {
                        DeviceId = req.DeviceId,
                        Name = req.Name,
                        Platform = req.Platform,
                        Status = DeviceStatuses.Pending,
                        SignPub = req.SignPub,
                        KxPub = req.KxPub,
                        SasCode = sas,
                        CreatedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    };
                    return JsonResp(HttpStatusCode.Created, new RegisterDeviceResponse
                    {
                        VaultId = _vaultId, DeviceId = req.DeviceId, Status = DeviceStatuses.Pending, SasCode = sas,
                    });
                }

                // Authenticated endpoints: verify Ed25519 signature!
                var callerId = request.Headers.GetValues("X-SnapBeam-Device").First();
                var ts = long.Parse(request.Headers.GetValues("X-SnapBeam-Timestamp").First());
                var nonce = request.Headers.GetValues("X-SnapBeam-Nonce").First();
                var sig = request.Headers.GetValues("X-SnapBeam-Signature").First();
                var caller = _devices[callerId];
                var canonical = SnapBeamCrypto.AuthCanonical(method, uri.PathAndQuery, SnapBeamCrypto.Sha256Hex(bodyBytes), ts, nonce);
                Assert.True(SnapBeamCrypto.VerifyCanonical(canonical, sig, caller.SignPub));

                if (path == "/v1/devices/me/status" && method == "GET")
                {
                    return JsonResp(HttpStatusCode.OK, new DeviceStatusResponse
                    {
                        VaultId = _vaultId,
                        DeviceId = callerId,
                        Status = caller.Status,
                        CurrentEpoch = _currentEpoch,
                        DeviceCert = caller.DeviceCert,
                        KeyWraps = _wraps.Where(w => w.TargetDeviceId == callerId).ToList(),
                    });
                }

                if (caller.Status == DeviceStatuses.Revoked)
                {
                    return JsonResp(HttpStatusCode.Forbidden, new ApiErrorEnvelope
                    {
                        Error = new ApiErrorDetail { Code = "device_revoked", Message = "device has been revoked" },
                    });
                }

                if (path == $"/v1/vaults/{_vaultId}/pairings" && method == "POST")
                {
                    return JsonResp(HttpStatusCode.Created, new CreatePairingResponse
                    {
                        PairCode = "PAIR1234",
                        VaultId = _vaultId,
                        ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 300_000,
                    });
                }

                if (path == "/v1/devices" && method == "GET")
                {
                    return JsonResp(HttpStatusCode.OK, new DeviceListResponse
                    {
                        VaultId = _vaultId,
                        CurrentEpoch = _currentEpoch,
                        Devices = _devices.Values.ToList(),
                    });
                }

                if (path.StartsWith("/v1/devices/") && path.EndsWith("/approve") && method == "POST")
                {
                    var targetId = path.Split('/')[3];
                    var req = JsonSerializer.Deserialize<ApproveDeviceRequest>(bodyBytes, SnapBeamJson.WireOptions)!;
                    _devices[targetId] = _devices[targetId] with { Status = DeviceStatuses.Active, DeviceCert = req.DeviceCert };
                    _wraps.Add(req.KeyWrap);
                    return JsonResp(HttpStatusCode.OK, new ApproveDeviceResponse
                    {
                        DeviceId = targetId, Status = DeviceStatuses.Active, CurrentEpoch = _currentEpoch,
                    });
                }

                if (path.StartsWith("/v1/devices/") && path.EndsWith("/revoke") && method == "POST")
                {
                    var targetId = path.Split('/')[3];
                    var req = JsonSerializer.Deserialize<RevokeDeviceRequest>(bodyBytes, SnapBeamJson.WireOptions)!;
                    _currentEpoch = req.Revoke.NewEpoch;
                    _devices[targetId] = _devices[targetId] with { Status = DeviceStatuses.Revoked };
                    _wraps.AddRange(req.KeyWraps);
                    return JsonResp(HttpStatusCode.OK, new RevokeDeviceResponse
                    {
                        RevokedDeviceId = targetId, CurrentEpoch = _currentEpoch,
                    });
                }

                if (path == "/v1/keys/wraps" && method == "GET")
                {
                    return JsonResp(HttpStatusCode.OK, new KeyWrapsResponse
                    {
                        VaultId = _vaultId,
                        CurrentEpoch = _currentEpoch,
                        KeyWraps = _wraps.Where(w => w.TargetDeviceId == callerId).ToList(),
                    });
                }

                if (path.StartsWith("/v1/blobs/") && method == "PUT")
                {
                    var blobId = path.Split('/')[3];
                    _blobs[blobId] = bodyBytes;
                    return JsonResp(HttpStatusCode.Created, new BlobUploadResponse
                    {
                        BlobId = blobId, Size = bodyBytes.Length, Sha256 = SnapBeamCrypto.Sha256Hex(bodyBytes),
                    });
                }

                if (path.StartsWith("/v1/blobs/") && method == "GET")
                {
                    var blobId = path.Split('/')[3];
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(_blobs[blobId]),
                    };
                }

                if (path == "/v1/items" && method == "POST")
                {
                    var item = JsonSerializer.Deserialize<SyncItem>(bodyBytes, SnapBeamJson.WireOptions)!;
                    _seq++;
                    var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                    _events.Add(new SyncEvent
                    {
                        Seq = _seq,
                        Type = SyncEventTypes.ItemCreated,
                        VaultId = _vaultId,
                        CreatedAt = now,
                        Payload = JsonSerializer.SerializeToElement(item, SnapBeamJson.WireOptions),
                    });
                    return JsonResp(HttpStatusCode.Created, new CreateItemResponse
                    {
                        ItemId = item.ItemId, Seq = _seq, CreatedAt = now,
                    });
                }

                if (path == "/v1/events" && method == "GET")
                {
                    var after = 0L;
                    var query = uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries);
                    foreach (var kv in query)
                    {
                        var parts = kv.Split('=');
                        if (parts.Length == 2 && parts[0] == "after")
                        {
                            long.TryParse(parts[1], out after);
                        }
                    }

                    return JsonResp(HttpStatusCode.OK, new EventsResponse
                    {
                        LatestSeq = _seq,
                        Events = _events.Where(e => e.Seq > after).ToList(),
                    });
                }

                if (path.StartsWith("/v1/items/") && method == "DELETE")
                {
                    var itemId = path.Split('/')[3];
                    DeletedItemIds.Add(itemId);
                    return JsonResp(HttpStatusCode.OK, new DeleteItemResponse { Deleted = true, ItemId = itemId });
                }

                return JsonResp(HttpStatusCode.NotFound, new ApiErrorEnvelope
                {
                    Error = new ApiErrorDetail { Code = "not_found", Message = "not found" },
                });
            }
        }

        private static HttpResponseMessage JsonResp<T>(HttpStatusCode status, T body)
        {
            var json = JsonSerializer.Serialize(body, SnapBeamJson.WireOptions);
            return new HttpResponseMessage(status)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
        }
    }
}
