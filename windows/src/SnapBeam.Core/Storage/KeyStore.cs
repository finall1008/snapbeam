using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using SnapBeam.Core.Crypto;
using SnapBeam.Core.Models;

namespace SnapBeam.Core.Storage;

public sealed class KeyStore
{
    public static string DefaultDirectoryPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".snapbeam");

    public string DirectoryPath { get; }
    public string IdentityFilePath { get; }
    public string InboxDirectoryPath { get; }

    private readonly object _lock = new();
    private VaultState _cachedState;

    public KeyStore(string? directoryPath = null, string? defaultDeviceName = null, string platform = DevicePlatforms.Windows)
    {
        DirectoryPath = string.IsNullOrWhiteSpace(directoryPath) ? DefaultDirectoryPath : directoryPath;
        IdentityFilePath = Path.Combine(DirectoryPath, "identity.json");
        InboxDirectoryPath = Path.Combine(DirectoryPath, "inbox");

        EnsureSecureDirectory(DirectoryPath);

        if (File.Exists(IdentityFilePath))
        {
            TryEnforceCurrentUserFileAcl(IdentityFilePath);
            var json = File.ReadAllText(IdentityFilePath, Encoding.UTF8);
            var loaded = JsonSerializer.Deserialize<VaultState>(json, SnapBeamJson.StorageOptions)
                ?? throw new InvalidDataException($"Failed to parse {IdentityFilePath}.");
            loaded.Config ??= new AppConfig();
            loaded.EpochKeys ??= new Dictionary<string, string>();
            loaded.KnownDevices ??= new Dictionary<string, DeviceInfo>();
            _cachedState = loaded;
        }
        else
        {
            var resolvedName = string.IsNullOrWhiteSpace(defaultDeviceName)
                ? Environment.MachineName
                : defaultDeviceName.Trim();
            if (string.IsNullOrWhiteSpace(resolvedName))
            {
                resolvedName = "Windows PC";
            }

            var identity = SnapBeamCrypto.GenerateIdentity(resolvedName, platform: platform);
            var initial = new VaultState
            {
                Identity = identity,
                Config = new AppConfig(),
            };
            WriteAtomicallySecure(initial, IdentityFilePath, DirectoryPath);
            _cachedState = initial;
        }
    }

    public VaultState GetStateSnapshot()
    {
        lock (_lock)
        {
            return _cachedState.DeepClone();
        }
    }

    public DeviceIdentity Identity
    {
        get
        {
            lock (_lock)
            {
                return _cachedState.Identity with { };
            }
        }
    }

    public void Update(Action<VaultState> mutate)
    {
        lock (_lock)
        {
            var next = _cachedState.DeepClone();
            mutate(next);
            WriteAtomicallySecure(next, IdentityFilePath, DirectoryPath);
            _cachedState = next;
        }
    }

    public void Save(VaultState newState)
    {
        lock (_lock)
        {
            var clone = newState.DeepClone();
            WriteAtomicallySecure(clone, IdentityFilePath, DirectoryPath);
            _cachedState = clone;
        }
    }

    public byte[] GetEpochKeyData(int epoch)
    {
        string? b64;
        lock (_lock)
        {
            _cachedState.EpochKeys.TryGetValue(epoch.ToString(), out b64);
        }

        if (string.IsNullOrWhiteSpace(b64))
        {
            throw new SnapBeamCryptoException($"Missing EpochKey for epoch {epoch}.");
        }

        return SnapBeamCrypto.DecodeBase64(b64, $"epoch_key_{epoch}", SnapBeamCrypto.KeySize);
    }

    public string EnsureInboxDirectory()
    {
        EnsureSecureDirectory(InboxDirectoryPath);
        return InboxDirectoryPath;
    }

    public string SaveInboxFile(byte[] data, long timestampMs, string originalFilename, string mime)
    {
        var inbox = EnsureInboxDirectory();
        var safeName = SanitizeFilename(originalFilename, mime);
        var candidate = Path.Combine(inbox, $"{timestampMs}_{safeName}");
        var suffix = 1;
        while (File.Exists(candidate))
        {
            candidate = Path.Combine(inbox, $"{timestampMs}_{suffix}_{safeName}");
            suffix++;
        }

        var tmpPath = Path.Combine(inbox, $".inbox.tmp.{Guid.NewGuid():N}");
        try
        {
            File.WriteAllBytes(tmpPath, data);
            TryEnforceCurrentUserFileAcl(tmpPath);
            File.Move(tmpPath, candidate, overwrite: false);
            TryEnforceCurrentUserFileAcl(candidate);
            return candidate;
        }
        catch
        {
            TryDeleteFile(tmpPath);
            throw;
        }
    }

    public static string SanitizeFilename(string? raw, string? mime)
    {
        var trimmed = (raw ?? string.Empty).Trim();
        if (!string.IsNullOrEmpty(trimmed))
        {
            // Handle both Windows and POSIX path separators safely.
            var lastSlash = trimmed.LastIndexOfAny(['/', '\\']);
            if (lastSlash >= 0 && lastSlash < trimmed.Length - 1)
            {
                trimmed = trimmed[(lastSlash + 1)..];
            }
            else if (lastSlash == trimmed.Length - 1)
            {
                trimmed = string.Empty;
            }
        }

        var sb = new StringBuilder(trimmed.Length);
        foreach (var ch in trimmed)
        {
            var allowed = char.IsLetterOrDigit(ch) || ch is '.' or '_' or '-';
            sb.Append(allowed ? ch : '_');
        }

        var cleaned = sb.ToString();
        while (cleaned.Contains("..", StringComparison.Ordinal))
        {
            cleaned = cleaned.Replace("..", "_", StringComparison.Ordinal);
        }

        cleaned = cleaned.Trim('.');
        if (string.IsNullOrEmpty(cleaned) || string.IsNullOrEmpty(cleaned.Trim('_')))
        {
            return DefaultFilenameForMime(mime);
        }

        // Guard against Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
        var stem = Path.GetFileNameWithoutExtension(cleaned).ToUpperInvariant();
        if (IsReservedWindowsName(stem))
        {
            cleaned = "_" + cleaned;
        }

        return cleaned.Length > 120 ? cleaned[..120] : cleaned;
    }

    private static bool IsReservedWindowsName(string upperStem)
    {
        return upperStem is "CON" or "PRN" or "AUX" or "NUL"
            or "COM1" or "COM2" or "COM3" or "COM4" or "COM5" or "COM6" or "COM7" or "COM8" or "COM9"
            or "LPT1" or "LPT2" or "LPT3" or "LPT4" or "LPT5" or "LPT6" or "LPT7" or "LPT8" or "LPT9";
    }

    private static string DefaultFilenameForMime(string? mime)
    {
        var lowered = (mime ?? string.Empty).ToLowerInvariant();
        if (lowered.Contains("png")) return "image.png";
        if (lowered.Contains("jpeg") || lowered.Contains("jpg")) return "image.jpg";
        if (lowered.Contains("tiff")) return "image.tiff";
        if (lowered.Contains("webp")) return "image.webp";
        if (lowered.Contains("gif")) return "image.gif";
        if (lowered.Contains("pdf")) return "document.pdf";
        if (lowered.Contains("text/plain")) return "note.txt";
        return "file.bin";
    }

    private static void EnsureSecureDirectory(string path)
    {
        if (!Directory.Exists(path))
        {
            Directory.CreateDirectory(path);
        }

        TryEnforceCurrentUserDirectoryAcl(path);
    }

    private static void WriteAtomicallySecure(VaultState state, string targetFilePath, string directory)
    {
        EnsureSecureDirectory(directory);
        var json = JsonSerializer.Serialize(state, SnapBeamJson.StorageOptions);
        var bytes = Encoding.UTF8.GetBytes(json);

        var tempPath = Path.Combine(directory, $".identity.tmp.{Guid.NewGuid():N}");
        try
        {
            File.WriteAllBytes(tempPath, bytes);
            TryEnforceCurrentUserFileAcl(tempPath);
            File.Move(tempPath, targetFilePath, overwrite: true);
            TryEnforceCurrentUserFileAcl(targetFilePath);
        }
        catch
        {
            TryDeleteFile(tempPath);
            throw;
        }
    }

    private static void TryEnforceCurrentUserDirectoryAcl(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var userSid = WindowsIdentity.GetCurrent().User;
            if (userSid is null) return;

            var dirInfo = new DirectoryInfo(path);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                userSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Non-NTFS filesystems (e.g. FAT32/network shares) may not support ACLs.
        }
    }

    private static void TryEnforceCurrentUserFileAcl(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var userSid = WindowsIdentity.GetCurrent().User;
            if (userSid is null) return;

            var fileInfo = new FileInfo(path);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                userSid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch
        {
            // Ignore on filesystems without NTFS ACL support.
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
        }
    }
}
