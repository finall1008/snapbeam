using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using SnapBeam.App.ViewModels;

namespace SnapBeam.App.Views;

public sealed partial class DevicesPage : Page
{
    public DevicesViewModel ViewModel { get; }

    public DevicesPage()
    {
        ViewModel = new DevicesViewModel(App.CurrentApp.Host);
        InitializeComponent();
        Unloaded += OnPageUnloaded;
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e)
    {
        ViewModel.Dispose();
    }

    public bool InvertBool(bool value) => !value;

    public InfoBarSeverity GetSeverity(bool isError) =>
        isError ? InfoBarSeverity.Error : InfoBarSeverity.Success;

    private void OnFeedbackClosed(InfoBar sender, object args) => ViewModel.ClearFeedback();

    private async void OnApproveDeviceClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: DeviceCardModel target }) return;

        var contentPanel = new StackPanel { Spacing = 12 };
        contentPanel.Children.Add(new TextBlock
        {
            Text = $"请确认待加入设备「{target.DisplayName}（{target.PlatformLabel}）」屏幕上显示的 6 位 SAS 安全核验码与下方完全一致：",
            TextWrapping = TextWrapping.Wrap,
        });
        contentPanel.Children.Add(new Border
        {
            Padding = new Thickness(20, 12, 20, 12),
            CornerRadius = new CornerRadius(8),
            HorizontalAlignment = HorizontalAlignment.Center,
            Background = (Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"],
            Child = new TextBlock
            {
                Text = target.SasGrouped,
                FontSize = 32,
                FontWeight = Microsoft.UI.Text.FontWeights.Bold,
                FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                CharacterSpacing = 80,
                IsTextSelectionEnabled = true,
            },
        });
        contentPanel.Children.Add(new TextBlock
        {
            Text = $"设备 ID：{target.Device.DeviceId}",
            FontSize = 12,
            Opacity = 0.7,
            TextWrapping = TextWrapping.Wrap,
        });

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "核验 6 位安全码 (SAS)",
            Content = contentPanel,
            PrimaryButtonText = "确认一致并批准",
            CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Primary,
        };

        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            await ViewModel.ApproveDeviceAsync(target);
        }
    }

    private async void OnRevokeDeviceClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: DeviceCardModel target }) return;

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "确认吊销设备",
            Content = new TextBlock
            {
                Text = $"确定要吊销「{target.DisplayName}」（{target.PlatformLabel}）吗？\n\n" +
                       $"系统将立即失效该设备凭证并断开其 WebSocket 连接，同时自动生成全新 Epoch {ViewModel.NextEpoch} 空间密钥仅分发给其余活跃设备。",
                TextWrapping = TextWrapping.Wrap,
            },
            PrimaryButtonText = "确认吊销并轮换密钥",
            CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Close,
        };

        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            await ViewModel.RevokeDeviceAsync(target);
        }
    }
}
