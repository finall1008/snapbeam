using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media.Imaging;
using SnapBeam.App.ViewModels;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.Storage.Streams;
using Windows.System;
using Windows.UI.Core;
using WinRT.Interop;

namespace SnapBeam.App.Views;

public sealed partial class SyncStreamPage : Page
{
    public SyncStreamViewModel ViewModel { get; }

    public SyncStreamPage()
    {
        ViewModel = new SyncStreamViewModel(App.CurrentApp.Host);
        InitializeComponent();
        Unloaded += OnPageUnloaded;
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e)
    {
        ViewModel.Dispose();
    }

    public InfoBarSeverity GetSeverity(bool isError) =>
        isError ? InfoBarSeverity.Error : InfoBarSeverity.Success;

    private void OnFeedbackClosed(InfoBar sender, object args) => ViewModel.ClearFeedback();

    private void OnComposeKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
        {
            var ctrlState = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control);
            if ((ctrlState & CoreVirtualKeyStates.Down) == CoreVirtualKeyStates.Down)
            {
                e.Handled = true;
                if (ViewModel.SendComposedTextCommand.CanExecute(null))
                {
                    ViewModel.SendComposedTextCommand.Execute(null);
                }
            }
        }
    }

    private async void OnPickFilesClick(object sender, RoutedEventArgs e)
    {
        if (App.CurrentApp.MainWindow is null) return;

        var picker = new FileOpenPicker
        {
            SuggestedStartLocation = PickerLocationId.PicturesLibrary,
            ViewMode = PickerViewMode.List,
        };
        picker.FileTypeFilter.Add("*");

        var hwnd = WindowNative.GetWindowHandle(App.CurrentApp.MainWindow);
        InitializeWithWindow.Initialize(picker, hwnd);

        var files = await picker.PickMultipleFilesAsync();
        if (files is null || files.Count == 0) return;

        var paths = files.Select(f => f.Path).Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
        await ViewModel.SendFilesAsync(paths, ViewModel.ComposeBurnAfterRead);
    }

    private void OnPageDragOver(object sender, DragEventArgs e)
    {
        if (!ViewModel.IsVaultActive)
        {
            e.AcceptedOperation = DataPackageOperation.None;
            return;
        }

        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = "加密同步到 SnapBeam";
            e.DragUIOverride.IsCaptionVisible = true;
            e.DragUIOverride.IsGlyphVisible = true;
        }
    }

    private async void OnPageDrop(object sender, DragEventArgs e)
    {
        if (!ViewModel.IsVaultActive || !e.DataView.Contains(StandardDataFormats.StorageItems)) return;

        var items = await e.DataView.GetStorageItemsAsync();
        var filePaths = items
            .OfType<StorageFile>()
            .Select(f => f.Path)
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .ToList();

        if (filePaths.Count > 0)
        {
            await ViewModel.SendFilesAsync(filePaths, ViewModel.ComposeBurnAfterRead);
        }
    }

    private void OnCopyContentClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SyncItemCardModel card })
        {
            ViewModel.CopyItemContent(card);
        }
    }

    private void OnCopyPathClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SyncItemCardModel card })
        {
            ViewModel.CopyItemPath(card);
        }
    }

    private void OnRevealInExplorerClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SyncItemCardModel card })
        {
            ViewModel.RevealInExplorer(card);
        }
    }

    private async void OnDeleteItemClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SyncItemCardModel card })
        {
            await ViewModel.DeleteItemAsync(card);
        }
    }

    private async void OnViewDetailClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: SyncItemCardModel card }) return;

        UIElement bodyElement;
        if (card.IsText)
        {
            bodyElement = new ScrollViewer
            {
                MaxHeight = 420,
                Content = new TextBlock
                {
                    Text = card.PreviewText,
                    TextWrapping = TextWrapping.Wrap,
                    IsTextSelectionEnabled = true,
                },
            };
        }
        else if (card.IsImage && card.Item.RawContent.Length > 0)
        {
            var fullBitmap = new BitmapImage();
            try
            {
                using var ras = new InMemoryRandomAccessStream();
                using (var writer = new DataWriter(ras.GetOutputStreamAt(0)))
                {
                    writer.WriteBytes(card.Item.RawContent);
                    await writer.StoreAsync();
                    await writer.FlushAsync();
                    writer.DetachStream();
                }
                ras.Seek(0);
                await fullBitmap.SetSourceAsync(ras);
            }
            catch
            {
            }

            bodyElement = new ScrollViewer
            {
                MaxHeight = 460,
                Content = new StackPanel
                {
                    Spacing = 8,
                    Children =
                    {
                        new Image { Source = fullBitmap, MaxHeight = 380, Stretch = Microsoft.UI.Xaml.Media.Stretch.Uniform },
                        new TextBlock
                        {
                            Text = $"{card.FilenameDisplay} · {card.SizeDisplay}" +
                                   (card.HasLocalFile ? $"\n{card.LocalFilePath}" : string.Empty),
                            TextWrapping = TextWrapping.Wrap,
                            IsTextSelectionEnabled = true,
                            Opacity = 0.75,
                        },
                    },
                },
            };
        }
        else
        {
            bodyElement = new TextBlock
            {
                Text = $"文件名：{card.FilenameDisplay}\n大小：{card.SizeDisplay}\nMIME：{card.Item.Meta.Mime}\n" +
                       (card.HasLocalFile ? $"保存位置：{card.LocalFilePath}" : "本机发送文件"),
                TextWrapping = TextWrapping.Wrap,
                IsTextSelectionEnabled = true,
            };
        }

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = $"{card.SenderDisplay} · {card.TimeDisplay}",
            Content = bodyElement,
            PrimaryButtonText = "复制内容",
            CloseButtonText = "关闭",
            DefaultButton = ContentDialogButton.Close,
        };

        var result = await dialog.ShowAsync();
        if (result == ContentDialogResult.Primary)
        {
            ViewModel.CopyItemContent(card);
        }
    }
}
