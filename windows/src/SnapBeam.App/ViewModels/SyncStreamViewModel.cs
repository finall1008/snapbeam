using System.Collections.ObjectModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Xaml.Media.Imaging;
using SnapBeam.App.Services;
using SnapBeam.Core.Models;
using SnapBeam.Core.Sync;
using Windows.Storage.Streams;

namespace SnapBeam.App.ViewModels;

public sealed partial class SyncItemCardModel : ObservableObject
{
    public DecryptedItem Item { get; }

    public string ItemId => Item.ItemId;
    public string SenderDisplay => Item.IsOutgoing ? "本机发出" : (string.IsNullOrWhiteSpace(Item.SenderName) ? Item.SenderDeviceId : Item.SenderName);
    public bool IsOutgoing => Item.IsOutgoing;
    public bool IsText => Item.Kind == ItemKinds.Text;
    public bool IsImage => Item.Kind == ItemKinds.Image;
    public bool IsFile => Item.Kind == ItemKinds.File;
    public bool BurnAfterRead => Item.BurnAfterRead;
    public bool HasLocalFile => !string.IsNullOrWhiteSpace(Item.LocalFilePath);
    public string LocalFilePath => Item.LocalFilePath ?? string.Empty;
    public string EpochBadge => $"Epoch {Item.Epoch}";
    public string PreviewText => Item.TextContent ?? string.Empty;
    public string FilenameDisplay => string.IsNullOrWhiteSpace(Item.Meta.Filename)
        ? (IsImage ? "剪贴板图片.png" : "文件")
        : Item.Meta.Filename;
    public string SizeDisplay => FormatBytes(Item.RawContent.Length);
    public string TimeDisplay => FormatTimestamp(Item.CreatedAt);
    public string KindGlyph => Item.Kind switch
    {
        ItemKinds.Text => "\uE8A5",  // Document / Text
        ItemKinds.Image => "\uE91B", // Photo
        _ => "\uE8B7",               // Folder / File
    };

    [ObservableProperty]
    public partial BitmapImage? ThumbnailImage { get; set; }

    public SyncItemCardModel(DecryptedItem item)
    {
        Item = item;
    }

    public async Task LoadThumbnailIfImageAsync()
    {
        if (!IsImage || Item.RawContent.Length == 0 || ThumbnailImage is not null)
        {
            return;
        }

        try
        {
            var bitmap = new BitmapImage
            {
                DecodePixelWidth = 260,
            };
            using var ras = new InMemoryRandomAccessStream();
            using (var writer = new DataWriter(ras.GetOutputStreamAt(0)))
            {
                writer.WriteBytes(Item.RawContent);
                await writer.StoreAsync();
                await writer.FlushAsync();
                writer.DetachStream();
            }
            ras.Seek(0);
            await bitmap.SetSourceAsync(ras);
            ThumbnailImage = bitmap;
        }
        catch
        {
            // Non-decodable binary image payload gracefully falls back to file info
        }
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes / (1024.0 * 1024.0):F2} MB";
    }

    public static string FormatTimestamp(long unixMs)
    {
        if (unixMs <= 0) return string.Empty;
        var local = DateTimeOffset.FromUnixTimeMilliseconds(unixMs).ToLocalTime();
        return local.Date == DateTimeOffset.Now.Date
            ? local.ToString("HH:mm:ss")
            : local.ToString("MM-dd HH:mm");
    }
}

public sealed partial class SyncStreamViewModel : ObservableObject, IDisposable
{
    private readonly AppHost _host;
    private readonly Dictionary<string, SyncItemCardModel> _cardCache = new(StringComparer.Ordinal);

    public ObservableCollection<SyncItemCardModel> FilteredItems { get; } = [];

    [ObservableProperty]
    public partial int SelectedFilterIndex { get; set; }

    [ObservableProperty]
    public partial string SearchQuery { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string ComposeText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool ComposeBurnAfterRead { get; set; }

    [ObservableProperty]
    public partial bool AutoSyncClipboard { get; set; } = true;

    [ObservableProperty]
    public partial bool IsVaultActive { get; set; }

    [ObservableProperty]
    public partial bool IsEmpty { get; set; } = true;

    [ObservableProperty]
    public partial string EmptyTitle { get; set; } = "尚未加入加密空间";

    [ObservableProperty]
    public partial string EmptySubtitle { get; set; } = "请先前往「设备与安全」创建新空间或输入配对码加入。";

    [ObservableProperty]
    public partial string? FeedbackMessage { get; set; }

    [ObservableProperty]
    public partial bool IsFeedbackError { get; set; }

    [ObservableProperty]
    public partial bool HasFeedback { get; set; }

    [ObservableProperty]
    public partial bool IsSending { get; set; }

    public SyncStreamViewModel(AppHost host)
    {
        _host = host;
        _host.SyncEngine.StateChanged += OnEngineChanged;
        _host.SyncEngine.ItemsChanged += OnEngineChanged;
        Refresh();
    }

    partial void OnSelectedFilterIndexChanged(int value) => RebuildFilteredList();
    partial void OnSearchQueryChanged(string value) => RebuildFilteredList();

    partial void OnAutoSyncClipboardChanged(bool value)
    {
        if (_host.SyncEngine.Config.AutoSyncClipboard != value)
        {
            _host.SyncEngine.UpdateAutoSyncClipboard(value);
        }
    }

    private void OnEngineChanged()
    {
        _host.RunOnUiThread(Refresh);
    }

    public void Refresh()
    {
        var state = _host.SyncEngine.StateSnapshot;
        IsVaultActive = state.DeviceStatus == DeviceStatuses.Active;
        AutoSyncClipboard = state.Config.AutoSyncClipboard;

        if (!IsVaultActive)
        {
            EmptyTitle = state.DeviceStatus switch
            {
                DeviceStatuses.Pending => "正在等待主设备批准加入",
                DeviceStatuses.Revoked => "当前设备已被吊销",
                _ => "尚未接入零知识加密空间",
            };
            EmptySubtitle = state.DeviceStatus switch
            {
                DeviceStatuses.Pending => "请前往「设备与安全」查看 6 位 SAS 安全码并在主设备上确认批准。",
                DeviceStatuses.Revoked => "请在「设备与安全」重新初始化或生成新身份后加入空间。",
                _ => "前往「设备与安全」创建新空间，或使用其他设备生成的 8 位配对码加入。",
            };
        }
        else
        {
            EmptyTitle = "暂无同步记录";
            EmptySubtitle = "复制文本或截图将自动加密同步，也可点击上方「推送当前剪贴板」或直接拖放文件到此窗口。";
        }

        RebuildFilteredList();
    }

    private void RebuildFilteredList()
    {
        var allItems = _host.SyncEngine.GetItems();
        var activeIds = new HashSet<string>(allItems.Select(i => i.ItemId), StringComparer.Ordinal);
        foreach (var staleId in _cardCache.Keys.Where(k => !activeIds.Contains(k)).ToList())
        {
            _cardCache.Remove(staleId);
        }

        var kindFilter = SelectedFilterIndex switch
        {
            1 => ItemKinds.Text,
            2 => ItemKinds.Image,
            3 => ItemKinds.File,
            _ => null,
        };
        var query = SearchQuery.Trim();

        FilteredItems.Clear();
        foreach (var item in allItems)
        {
            if (kindFilter is not null && item.Kind != kindFilter) continue;

            if (!string.IsNullOrEmpty(query))
            {
                var matchesText = item.TextContent?.Contains(query, StringComparison.OrdinalIgnoreCase) == true;
                var matchesFile = item.Meta.Filename.Contains(query, StringComparison.OrdinalIgnoreCase);
                var matchesSender = item.SenderName.Contains(query, StringComparison.OrdinalIgnoreCase);
                if (!matchesText && !matchesFile && !matchesSender) continue;
            }

            if (!_cardCache.TryGetValue(item.ItemId, out var card) || card.Item.Seq != item.Seq)
            {
                card = new SyncItemCardModel(item);
                _cardCache[item.ItemId] = card;
                if (card.IsImage)
                {
                    _ = card.LoadThumbnailIfImageAsync();
                }
            }

            FilteredItems.Add(card);
        }

        IsEmpty = FilteredItems.Count == 0;
    }

    [RelayCommand]
    public async Task PushClipboardAsync()
    {
        if (!IsVaultActive) return;
        ClearFeedback();
        var content = _host.ClipboardMonitor.ReadCurrentContent(
            respectSuppression: false,
            ignoreSensitiveMarkers: false);
        if (content is null)
        {
            SetFeedback("当前剪贴板为空，或包含密码管理器/隐私保护标记已跳过。", isError: true);
            return;
        }

        IsSending = true;
        try
        {
            if (content.Kind == ClipboardContentKind.Text && !string.IsNullOrEmpty(content.Text))
            {
                await _host.SyncEngine.SendTextAsync(content.Text, route: ItemRoutes.Clipboard);
                SetFeedback("已加密推送剪贴板文本。", isError: false);
            }
            else if (content.Kind == ClipboardContentKind.Image && content.RawBytes.Length > 0)
            {
                await _host.SyncEngine.SendImageAsync(content.RawBytes, content.Filename, content.Mime, route: ItemRoutes.Clipboard);
                SetFeedback("已加密推送剪贴板图片。", isError: false);
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"推送失败：{ex.Message}", isError: true);
        }
        finally
        {
            IsSending = false;
        }
    }

    [RelayCommand]
    public async Task SendComposedTextAsync()
    {
        if (!IsVaultActive || string.IsNullOrWhiteSpace(ComposeText)) return;
        ClearFeedback();
        IsSending = true;
        try
        {
            var text = ComposeText;
            var burn = ComposeBurnAfterRead;
            await _host.SyncEngine.SendTextAsync(text, route: ItemRoutes.Clipboard, burnAfterRead: burn);
            ComposeText = string.Empty;
            ComposeBurnAfterRead = false;
            SetFeedback(burn ? "已发送阅后即焚文本。" : "已加密发送文本。", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"发送失败：{ex.Message}", isError: true);
        }
        finally
        {
            IsSending = false;
        }
    }

    public async Task SendFilesAsync(IReadOnlyList<string> filePaths, bool burnAfterRead = false)
    {
        if (!IsVaultActive || filePaths.Count == 0) return;
        ClearFeedback();
        IsSending = true;
        var sentCount = 0;
        try
        {
            foreach (var path in filePaths)
            {
                if (!File.Exists(path)) continue;
                await _host.SyncEngine.SendFileAsync(path, route: ItemRoutes.Inbox, burnAfterRead: burnAfterRead);
                sentCount++;
            }
            if (sentCount > 0)
            {
                SetFeedback($"已加密发送 {sentCount} 个文件。", isError: false);
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"发送文件失败：{ex.Message}", isError: true);
        }
        finally
        {
            IsSending = false;
        }
    }

    [RelayCommand]
    public async Task SyncNowAsync()
    {
        if (!IsVaultActive) return;
        ClearFeedback();
        try
        {
            await _host.SyncEngine.SyncKeyWrapsAsync();
            await _host.SyncEngine.SyncEventsAsync();
            SetFeedback("已与服务端同步最新事件。", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"同步失败：{ex.Message}", isError: true);
        }
    }

    public void CopyItemContent(SyncItemCardModel card)
    {
        if (card.IsText && card.Item.TextContent is not null)
        {
            _host.ClipboardMonitor.WriteText(card.Item.TextContent);
            SetFeedback("已复制文本到剪贴板。", isError: false);
        }
        else if (card.IsImage && card.Item.RawContent.Length > 0)
        {
            _host.ClipboardMonitor.WriteImage(card.Item.RawContent, card.Item.Meta.Mime);
            SetFeedback("已复制图片到剪贴板（PNG + DIB）。", isError: false);
        }
        else if (card.HasLocalFile)
        {
            _host.ClipboardMonitor.WriteText(card.LocalFilePath);
            SetFeedback("已复制本地文件路径到剪贴板。", isError: false);
        }
    }

    public void CopyItemPath(SyncItemCardModel card)
    {
        if (!card.HasLocalFile) return;
        _host.ClipboardMonitor.WriteText(card.LocalFilePath);
        SetFeedback("已复制文件路径到剪贴板。", isError: false);
    }

    public void RevealInExplorer(SyncItemCardModel card)
    {
        if (!card.HasLocalFile || !File.Exists(card.LocalFilePath)) return;
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"/select,\"{card.LocalFilePath}\"",
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            SetFeedback($"打开资源管理器失败：{ex.Message}", isError: true);
        }
    }

    public async Task DeleteItemAsync(SyncItemCardModel card)
    {
        ClearFeedback();
        try
        {
            await _host.SyncEngine.DeleteItemAsync(card.ItemId);
        }
        catch (Exception ex)
        {
            SetFeedback($"删除失败：{ex.Message}", isError: true);
        }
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
        _host.SyncEngine.ItemsChanged -= OnEngineChanged;
    }
}
