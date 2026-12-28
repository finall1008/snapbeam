using System.Net.WebSockets;
using System.Text.Json;
using SnapBeam.Core.Models;

namespace SnapBeam.Core.Network;

public sealed class SnapBeamWebSocketClient : IDisposable
{
    private static readonly int[] BackoffSeconds = [1, 2, 4, 8, 16, 30];

    private readonly SnapBeamApiClient _apiClient;
    private readonly object _lock = new();
    private CancellationTokenSource? _cts;
    private Task? _loopTask;

    public SnapBeamWebSocketClient(SnapBeamApiClient apiClient)
    {
        _apiClient = apiClient;
    }

    public void Start(
        Func<DeviceIdentity> identityProvider,
        Action<ConnectionState> onStateChanged,
        Func<SyncEvent, Task> onEvent,
        Func<Task> onReconnectSync)
    {
        Stop();

        var cts = new CancellationTokenSource();
        lock (_lock)
        {
            _cts = cts;
            _loopTask = Task.Run(() => RunLoopAsync(identityProvider, onStateChanged, onEvent, onReconnectSync, cts.Token));
        }
    }

    public void Stop()
    {
        CancellationTokenSource? cts;
        lock (_lock)
        {
            cts = _cts;
            _cts = null;
            _loopTask = null;
        }

        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch
            {
            }
            cts.Dispose();
        }
    }

    private async Task RunLoopAsync(
        Func<DeviceIdentity> identityProvider,
        Action<ConnectionState> onStateChanged,
        Func<SyncEvent, Task> onEvent,
        Func<Task> onReconnectSync,
        CancellationToken ct)
    {
        var attempt = 0;
        var receiveBuffer = new byte[16 * 1024];

        while (!ct.IsCancellationRequested)
        {
            onStateChanged(ConnectionState.Connecting);
            ClientWebSocket? ws = null;
            try
            {
                var identity = identityProvider();
                var (wsUri, headers) = _apiClient.BuildWebSocketConnectionInfo(identity);

                ws = new ClientWebSocket();
                ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(25);
                foreach (var (key, value) in headers)
                {
                    ws.Options.SetRequestHeader(key, value);
                }

                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connectCts.CancelAfter(TimeSpan.FromSeconds(20));
                await ws.ConnectAsync(wsUri, connectCts.Token).ConfigureAwait(false);

                attempt = 0;
                onStateChanged(ConnectionState.Connected);

                // Kick off reconnect catch-up sync in background so receive pump is never blocked
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await onReconnectSync().ConfigureAwait(false);
                    }
                    catch
                    {
                        // SyncEngine handles and surfaces errors
                    }
                }, ct);

                using var messageStream = new MemoryStream();
                while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
                {
                    messageStream.SetLength(0);
                    WebSocketReceiveResult result;
                    do
                    {
                        result = await ws.ReceiveAsync(new ArraySegment<byte>(receiveBuffer), ct).ConfigureAwait(false);
                        if (result.MessageType == WebSocketMessageType.Close)
                        {
                            break;
                        }

                        if (result.Count > 0)
                        {
                            messageStream.Write(receiveBuffer, 0, result.Count);
                        }
                    }
                    while (!result.EndOfMessage);

                    if (result.MessageType == WebSocketMessageType.Close)
                    {
                        break;
                    }

                    if (messageStream.Length == 0)
                    {
                        continue;
                    }

                    try
                    {
                        var ev = JsonSerializer.Deserialize<SyncEvent>(
                            messageStream.GetBuffer().AsSpan(0, (int)messageStream.Length),
                            SnapBeamJson.WireOptions);
                        if (ev is not null && !string.IsNullOrWhiteSpace(ev.Type))
                        {
                            await onEvent(ev).ConfigureAwait(false);
                        }
                    }
                    catch
                    {
                        // Ignore malformed event frames
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                // Reconnect with exponential backoff
            }
            finally
            {
                if (ws is not null)
                {
                    try
                    {
                        if (ws.State == WebSocketState.Open)
                        {
                            using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                            await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "closing", closeCts.Token)
                                .ConfigureAwait(false);
                        }
                    }
                    catch
                    {
                    }
                    ws.Dispose();
                }

                onStateChanged(ConnectionState.Disconnected);
            }

            if (ct.IsCancellationRequested)
            {
                break;
            }

            var delaySeconds = BackoffSeconds[Math.Min(attempt, BackoffSeconds.Length - 1)];
            attempt++;
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(delaySeconds), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public void Dispose()
    {
        Stop();
    }
}
