// Small services: preferences, the clipboard, the favicon cache, the generator.

using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using NinetyNine.VaultKit;

namespace NinetyNine.App;

/// App preferences (no vault data, SPEC §1) in %LOCALAPPDATA%\99Passwords\settings.json.
public sealed class Prefs
{
    public int AutoLockMinutes { get; set; } = 5;
    public int GenLength { get; set; } = 20;
    public bool GenSymbols { get; set; } = true;
    public bool GenWords { get; set; }
    /// More extension ids (a packed build) besides the built-in one.
    public List<string> ExtensionIds { get; set; } = new();

    public static string Dir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "99Passwords");
    static string FilePath => Path.Combine(Dir, "settings.json");

    public static Prefs Current { get; } = Load();

    static Prefs Load()
    {
        try { return JsonSerializer.Deserialize<Prefs>(File.ReadAllText(FilePath)) ?? new(); }
        catch { return new(); }
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Dir);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { }
    }
}

/// The password generator with the last used options, shared by new logins
/// and the extension's Generate.
public static class PasswordGenerator
{
    public static string? Make() => Make(Prefs.Current.GenLength, Prefs.Current.GenSymbols, Prefs.Current.GenWords);

    public static string? Make(int length, bool symbols, bool words)
    {
        try
        {
            if (words) return Vault.Passphrase(Math.Max(3, length / 4));
            var flags = PasswordClass.Lower | PasswordClass.Upper | PasswordClass.Digits;
            if (symbols) flags |= PasswordClass.Symbols;
            return Vault.Password(Math.Clamp(length, 4, 128), flags);
        }
        catch { return null; }
    }
}

/// Copies secrets so that Windows keeps them out of clipboard history and
/// cloud sync, and clears them after a while if nothing replaced them.
public static class SecureClipboard
{
    static string? last;

    public static void Copy(string value, TimeSpan? clearAfter)
    {
        var data = new DataObject();
        data.SetText(value);
        if (clearAfter != null)
        {
            // Honoured by clipboard history, cloud clipboard and most managers.
            data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[] { 0, 0, 0, 0 }));
            data.SetData("CanIncludeInClipboardHistory", new MemoryStream(new byte[] { 0, 0, 0, 0 }));
            data.SetData("CanUploadToCloudClipboard", new MemoryStream(new byte[] { 0, 0, 0, 0 }));
        }
        try { Clipboard.SetDataObject(data, copy: true); } catch (COMException) { return; }
        if (clearAfter is not { } delay) return;
        last = value;
        var mine = value;
        _ = Task.Delay(delay).ContinueWith(_ => Application.Current?.Dispatcher.Invoke(() =>
        {
            try
            {
                if (last == mine && Clipboard.ContainsText() && Clipboard.GetText() == mine) Clipboard.Clear();
            }
            catch (COMException) { }
            if (last == mine) last = null;
        }));
    }
}

/// Encrypted favicons (SPEC §10) in %LOCALAPPDATA%\99Passwords\favicons.
public static class FaviconCache
{
    static string Dir => Path.Combine(Prefs.Dir, "favicons");

    /// Call on the vault thread.
    public static void Store(Session s, string host, byte[] png)
    {
        try
        {
            Directory.CreateDirectory(Dir);
            File.WriteAllBytes(Path.Combine(Dir, s.FaviconName(host)), s.FaviconSeal(host, png));
        }
        catch { }
    }

    /// Call on the vault thread.
    public static byte[]? Load(Session s, string host)
    {
        try
        {
            var path = Path.Combine(Dir, s.FaviconName(host));
            return File.Exists(path) ? s.FaviconOpen(host, File.ReadAllBytes(path)) : null;
        }
        catch { return null; }
    }
}

/// "https://Github.com/login" -> "github.com".
public static class Hosts
{
    public static string Normalise(string s)
    {
        var h = s.Trim().ToLowerInvariant();
        if (h.Contains("://") && Uri.TryCreate(h, UriKind.Absolute, out var u) && u.Host.Length > 0) h = u.Host;
        else if (Uri.TryCreate("https://" + h, UriKind.Absolute, out var v) && v.Host.Length > 0) h = v.Host;
        return h.Trim('.', '/');
    }
}
