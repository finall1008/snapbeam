using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SnapBeam.Core.Crypto;
using SnapBeam.Core.Models;

namespace SnapBeam.Core.Network;

public sealed class SnapBeamApiException : Exception
{
    public int StatusCode { get; }
    public string ErrorCode { get; }
    public string ErrorMessage { get; }

    public bool IsDeviceRevoked =>
        StatusCode == (int)HttpStatusCode.Forbidden &&
        string.Equals(ErrorCode, "device_revoked", StringComparison.Ordinal);

    public SnapBeamApiException(int statusCode, string errorCode, string errorMessage)
        : base($"HTTP {statusCode} [{errorCode}]: {errorMessage}")
    {
        StatusCode = statusCode;
        ErrorCode = errorCode;
        ErrorMessage = errorMessage;
    }
}

public sealed class SnapBeamApiClient : IDisposable
{
    private readonly object _urlLock = new();
    private string _baseUrl;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;

    public SnapBeamApiClient(string baseUrl, HttpClient? httpClient = null)
    {
        _baseUrl = NormalizeBaseUrl(baseUrl);
        if (httpClient is not null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            _httpClient = new HttpClient
            {
                Timeout = TimeSpan.FromSeconds(120),
            };
            _ownsHttpClient = true;
        }
    }

    public string BaseUrl
    {
        get
        {
            lock (_urlLock)
            {
                return _baseUrl;
            }
        }
        set
        {
            lock (_urlLock)
            {
                _baseUrl = NormalizeBaseUrl(value);
            }
        }
    }

    public static string NormalizeBaseUrl(string? raw)
    {
        var trimmed = (raw ?? string.Empty).Trim();
        while (trimmed.EndsWith('/'))
        {
            trimmed = trimmed[..^1];
        }
        return trimmed;
    }

    // 4.1 GET /healthz
    public Task<HealthResponse> HealthzAsync(CancellationToken ct = default) =>
        SendJsonAsync<object, HealthResponse>(HttpMethod.Get, "/healthz", null, null, null, ct);

    // 4.2 POST /v1/vaults/bootstrap
    public Task<BootstrapResponse> BootstrapAsync(
        BootstrapRequest request,
        string? bootstrapToken = null,
        CancellationToken ct = default)
    {
        Dictionary<string, string>? headers = null;
        if (!string.IsNullOrWhiteSpace(bootstrapToken))
        {
            headers = new Dictionary<string, string>
            {
                ["X-SnapBeam-Bootstrap-Token"] = bootstrapToken.Trim(),
            };
        }

        return SendJsonAsync<BootstrapRequest, BootstrapResponse>(
            HttpMethod.Post, "/v1/vaults/bootstrap", request, null, headers, ct);
    }

    // 4.3 POST /v1/vaults/{vault_id}/pairings
    public Task<CreatePairingResponse> CreatePairingAsync(
        string vaultId,
        DeviceIdentity identity,
        int ttlSeconds = 300,
        CancellationToken ct = default) =>
        SendJsonAsync<CreatePairingRequest, CreatePairingResponse>(
            HttpMethod.Post,
            $"/v1/vaults/{Uri.EscapeDataString(vaultId)}/pairings",
            new CreatePairingRequest { TtlSeconds = ttlSeconds },
            identity,
            null,
            ct);

    // 4.4 POST /v1/devices/register
    public Task<RegisterDeviceResponse> RegisterDeviceAsync(
        RegisterDeviceRequest request,
        CancellationToken ct = default) =>
        SendJsonAsync<RegisterDeviceRequest, RegisterDeviceResponse>(
            HttpMethod.Post, "/v1/devices/register", request, null, null, ct);

    // 4.5 GET /v1/devices/me/status
    public Task<DeviceStatusResponse> GetMyStatusAsync(
        DeviceIdentity identity,
        CancellationToken ct = default) =>
        SendJsonAsync<object, DeviceStatusResponse>(
            HttpMethod.Get, "/v1/devices/me/status", null, identity, null, ct);

    // 4.6 GET /v1/devices
    public Task<DeviceListResponse> ListDevicesAsync(
        DeviceIdentity identity,
        CancellationToken ct = default) =>
        SendJsonAsync<object, DeviceListResponse>(
            HttpMethod.Get, "/v1/devices", null, identity, null, ct);

    // 4.7 POST /v1/devices/{device_id}/approve
    public Task<ApproveDeviceResponse> ApproveDeviceAsync(
        string deviceId,
        ApproveDeviceRequest request,
        DeviceIdentity identity,
        CancellationToken ct = default) =>
        SendJsonAsync<ApproveDeviceRequest, ApproveDeviceResponse>(
            HttpMethod.Post,
            $"/v1/devices/{Uri.EscapeDataString(deviceId)}/approve",
            request,
            identity,
            null,
            ct);

    // 4.8 POST /v1/devices/{device_id}/revoke
    public Task<RevokeDeviceResponse> RevokeDeviceAsync(
        string deviceId,
        RevokeDeviceRequest request,
        DeviceIdentity identity,
        CancellationToken ct = default) =>
        SendJsonAsync<RevokeDeviceRequest, RevokeDeviceResponse>(
            HttpMethod.Post,
            $"/v1/devices/{Uri.EscapeDataString(deviceId)}/revoke",
            request,
            identity,
            null,
            ct);

    // 4.9 GET /v1/keys/wraps
    public Task<KeyWrapsResponse> GetKeyWrapsAsync(
        DeviceIdentity identity,
        int? epoch = null,
        CancellationToken ct = default)
    {
        var path = epoch.HasValue ? $"/v1/keys/wraps?epoch={epoch.Value}" : "/v1/keys/wraps";
        return SendJsonAsync<object, KeyWrapsResponse>(HttpMethod.Get, path, null, identity, null, ct);
    }

    // 4.10 PUT /v1/blobs/{blob_id}
    public async Task<BlobUploadResponse> UploadBlobAsync(
        string blobId,
        byte[] ciphertext,
        long? expiresAt,
        DeviceIdentity identity,
        CancellationToken ct = default)
    {
        var extraHeaders = new Dictionary<string, string>();
        if (expiresAt.HasValue)
        {
            extraHeaders["X-SnapBeam-Expires-At"] = expiresAt.Value.ToString(CultureInfo.InvariantCulture);
        }

        var responseBytes = await PerformRawRequestAsync(
            HttpMethod.Put,
            $"/v1/blobs/{Uri.EscapeDataString(blobId)}",
            ciphertext,
            "application/octet-stream",
            identity,
            extraHeaders,
            ct).ConfigureAwait(false);

        return JsonSerializer.Deserialize<BlobUploadResponse>(responseBytes, SnapBeamJson.WireOptions)
            ?? throw new InvalidDataException("Empty response from PUT /v1/blobs.");
    }

    // 4.10 GET /v1/blobs/{blob_id}
    public Task<byte[]> DownloadBlobAsync(
        string blobId,
        DeviceIdentity identity,
        CancellationToken ct = default) =>
        PerformRawRequestAsync(
            HttpMethod.Get,
            $"/v1/blobs/{Uri.EscapeDataString(blobId)}",
            null,
            null,
            identity,
            null,
            ct);

    // 4.11 POST /v1/items
    public Task<CreateItemResponse> CreateItemAsync(
        SyncItem item,
        DeviceIdentity identity,
        CancellationToken ct = default) =>
        SendJsonAsync<SyncItem, CreateItemResponse>(
            HttpMethod.Post, "/v1/items", item, identity, null, ct);

    // 4.12 GET /v1/events
    public Task<EventsResponse> GetEventsAsync(
        long after,
        int limit,
        DeviceIdentity identity,
        CancellationToken ct = default) =>
        SendJsonAsync<object, EventsResponse>(
            HttpMethod.Get,
            $"/v1/events?after={after}&limit={limit}",
            null,
            identity,
            null,
            ct);

    // 4.13 DELETE /v1/items/{item_id}
    public Task<DeleteItemResponse> DeleteItemAsync(
        string itemId,
        DeviceIdentity identity,
        CancellationToken ct = default) =>
        SendJsonAsync<object, DeleteItemResponse>(
            HttpMethod.Delete,
            $"/v1/items/{Uri.EscapeDataString(itemId)}",
            null,
            identity,
            null,
            ct);

    // 4.14 Build signed WebSocket URI and Headers
    public (Uri WsUri, Dictionary<string, string> Headers) BuildWebSocketConnectionInfo(DeviceIdentity identity)
    {
        var currentBase = BaseUrl;
        if (!Uri.TryCreate(currentBase, UriKind.Absolute, out var baseUri))
        {
            throw new UriFormatException($"Invalid server URL: {currentBase}");
        }

        var scheme = baseUri.Scheme.ToLowerInvariant() switch
        {
            "http" => "ws",
            "https" => "wss",
            "ws" => "ws",
            "wss" => "wss",
            _ => throw new UriFormatException($"Unsupported server scheme: {baseUri.Scheme}"),
        };

        var basePath = baseUri.AbsolutePath.TrimEnd('/');
        var wsPath = basePath + "/v1/ws";
        var builder = new UriBuilder(baseUri)
        {
            Scheme = scheme,
            Path = wsPath,
            Query = string.Empty,
        };
        var wsUri = builder.Uri;

        var timestampMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var nonce = Guid.NewGuid().ToString("D").ToLowerInvariant();
        var requestUri = wsUri.PathAndQuery;
        var signature = SnapBeamCrypto.SignAuthRequest(
            identity,
            "GET",
            requestUri,
            ReadOnlySpan<byte>.Empty,
            timestampMs,
            nonce);

        var headers = new Dictionary<string, string>
        {
            ["X-SnapBeam-Device"] = identity.DeviceId,
            ["X-SnapBeam-Timestamp"] = timestampMs.ToString(CultureInfo.InvariantCulture),
            ["X-SnapBeam-Nonce"] = nonce,
            ["X-SnapBeam-Signature"] = signature,
        };

        return (wsUri, headers);
    }

    private async Task<TResp> SendJsonAsync<TReq, TResp>(
        HttpMethod method,
        string pathAndQuery,
        TReq? bodyObj,
        DeviceIdentity? identity,
        Dictionary<string, string>? extraHeaders,
        CancellationToken ct)
    {
        byte[]? bodyBytes = null;
        string? contentType = null;
        if (bodyObj is not null)
        {
            bodyBytes = JsonSerializer.SerializeToUtf8Bytes(bodyObj, SnapBeamJson.WireOptions);
            contentType = "application/json";
        }

        var respBytes = await PerformRawRequestAsync(
            method, pathAndQuery, bodyBytes, contentType, identity, extraHeaders, ct).ConfigureAwait(false);

        try
        {
            return JsonSerializer.Deserialize<TResp>(respBytes, SnapBeamJson.WireOptions)
                ?? throw new InvalidDataException($"Null JSON response for {method} {pathAndQuery}.");
        }
        catch (JsonException ex)
        {
            var preview = Encoding.UTF8.GetString(respBytes, 0, Math.Min(respBytes.Length, 256));
            throw new InvalidDataException($"Failed to decode JSON response ({ex.Message}): {preview}", ex);
        }
    }

    private (Uri Url, string RequestUri) BuildRequestUri(string pathAndQuery)
    {
        var currentBase = BaseUrl;
        if (!Uri.TryCreate(currentBase, UriKind.Absolute, out var baseUri))
        {
            throw new UriFormatException($"Invalid server URL: {currentBase}");
        }

        var normalized = pathAndQuery.StartsWith('/') ? pathAndQuery : "/" + pathAndQuery;
        var qIndex = normalized.IndexOf('?');
        var pathPart = qIndex >= 0 ? normalized[..qIndex] : normalized;
        var queryPart = qIndex >= 0 ? normalized[(qIndex + 1)..] : string.Empty;

        var basePath = baseUri.AbsolutePath.TrimEnd('/');
        var fullPath = basePath + pathPart;

        var builder = new UriBuilder(baseUri)
        {
            Path = fullPath,
            Query = queryPart,
        };
        var finalUri = builder.Uri;
        return (finalUri, finalUri.PathAndQuery);
    }

    private async Task<byte[]> PerformRawRequestAsync(
        HttpMethod method,
        string pathAndQuery,
        byte[]? bodyBytes,
        string? contentType,
        DeviceIdentity? identity,
        Dictionary<string, string>? extraHeaders,
        CancellationToken ct)
    {
        var (url, requestUri) = BuildRequestUri(pathAndQuery);
        using var req = new HttpRequestMessage(method, url);

        if (bodyBytes is not null)
        {
            req.Content = new ByteArrayContent(bodyBytes);
            if (!string.IsNullOrWhiteSpace(contentType))
            {
                req.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
            }
        }

        if (extraHeaders is not null)
        {
            foreach (var (key, value) in extraHeaders)
            {
                req.Headers.TryAddWithoutValidation(key, value);
            }
        }

        if (identity is not null)
        {
            var timestampMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var nonce = Guid.NewGuid().ToString("D").ToLowerInvariant();
            var signature = SnapBeamCrypto.SignAuthRequest(
                identity,
                method.Method,
                requestUri,
                bodyBytes is null ? ReadOnlySpan<byte>.Empty : bodyBytes.AsSpan(),
                timestampMs,
                nonce);

            req.Headers.TryAddWithoutValidation("X-SnapBeam-Device", identity.DeviceId);
            req.Headers.TryAddWithoutValidation("X-SnapBeam-Timestamp", timestampMs.ToString(CultureInfo.InvariantCulture));
            req.Headers.TryAddWithoutValidation("X-SnapBeam-Nonce", nonce);
            req.Headers.TryAddWithoutValidation("X-SnapBeam-Signature", signature);
        }

        using var resp = await _httpClient.SendAsync(req, HttpCompletionOption.ResponseContentRead, ct)
            .ConfigureAwait(false);
        var respBytes = await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);

        if (!resp.IsSuccessStatusCode)
        {
            ApiErrorEnvelope? envelope = null;
            try
            {
                envelope = JsonSerializer.Deserialize<ApiErrorEnvelope>(respBytes, SnapBeamJson.WireOptions);
            }
            catch
            {
                // Non-JSON error body
            }

            if (envelope?.Error is not null && !string.IsNullOrWhiteSpace(envelope.Error.Code))
            {
                throw new SnapBeamApiException((int)resp.StatusCode, envelope.Error.Code, envelope.Error.Message);
            }

            var rawText = Encoding.UTF8.GetString(respBytes);
            throw new SnapBeamApiException((int)resp.StatusCode, $"http_{(int)resp.StatusCode}", rawText);
        }

        return respBytes;
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
