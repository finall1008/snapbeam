using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using SnapBeam.App.ViewModels;

namespace SnapBeam.App.Views;

public sealed partial class SettingsPage : Page
{
    public SettingsViewModel ViewModel { get; }

    public SettingsPage()
    {
        ViewModel = new SettingsViewModel(App.CurrentApp.Host);
        InitializeComponent();
        Unloaded += OnPageUnloaded;
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e)
    {
        ViewModel.Dispose();
    }

    public bool InvertBool(bool value) => !value;

    public InfoBarSeverity GetHealthSeverity(bool succeeded) =>
        succeeded ? InfoBarSeverity.Success : InfoBarSeverity.Error;

    private void OnNoticeClosed(InfoBar sender, object args)
    {
        ViewModel.HasNotice = false;
    }

    private async void OnResetVaultClick(object sender, RoutedEventArgs e)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "确认重置本地身份与空间配置",
            Content = new TextBlock
            {
                Text = "这将清除本机已保存的 Vault 关联与 Epoch 密钥，并生成全新的 Ed25519 / X25519 密钥对。\n\n已保存在收件箱目录的文件不会被删除。确定继续吗？",
                TextWrapping = TextWrapping.Wrap,
            },
            PrimaryButtonText = "确认重置",
            CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Close,
        };

        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            ViewModel.ResetLocalVaultAndIdentity();
        }
    }
}
