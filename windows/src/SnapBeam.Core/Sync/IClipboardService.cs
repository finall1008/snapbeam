using System.Text;
using SnapBeam.Core.Crypto;

namespace SnapBeam.Core.Sync;

public enum ClipboardContentKind
{
    Text,
    Image,
}

public sealed record ClipboardContent
{
    public ClipboardContentKind Kind { get; init; }
    public string? Text { get; init; }
    public byte[] RawBytes { get; init; } = [];
    public string Mime { get; init; } = "text/plain; charset=utf-8";
    public string Filename { get; init; } = string.Empty;

    public string Sha256Hex => SnapBeamCrypto.Sha256Hex(RawBytes);

    public static ClipboardContent FromText(string text) => new()
    {
        Kind = ClipboardContentKind.Text,
        Text = text,
        RawBytes = Encoding.UTF8.GetBytes(text),
        Mime = "text/plain; charset=utf-8",
        Filename = string.Empty,
    };

    public static ClipboardContent FromImage(byte[] data, string mime = "image/png", string filename = "clipboard.png") => new()
    {
        Kind = ClipboardContentKind.Image,
        Text = null,
        RawBytes = data,
        Mime = mime,
        Filename = filename,
    };
}

public interface IClipboardService : IDisposable
{
    event Action<ClipboardContent>? ClipboardChanged;

    bool IsMonitoring { get; }

    void Start();
    void Stop();

    ClipboardContent? ReadCurrentContent(bool respectSuppression = false, bool ignoreSensitiveMarkers = false);

    void WriteText(string text);
    void WriteImage(byte[] imageBytes, string mime = "image/png");

    void SuppressHash(string sha256Hex);
    bool IsHashSuppressed(string sha256Hex);
}
