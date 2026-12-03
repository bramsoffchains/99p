// Bridge messages (SPEC §12.2): the Windows twin of macos/BridgeServer/Messages.swift.

using System.Text.Json.Nodes;

namespace NinetyNine.VaultKit.Bridge;

public sealed class BrowserSite
{
    public string Host { get; }
    public string Origin { get; }
    public bool HasExplicitPort { get; }
    public string Website => HasExplicitPort ? Origin : Host;

    BrowserSite(string host, string origin, bool hasExplicitPort) =>
        (Host, Origin, HasExplicitPort) = (host, origin, hasExplicitPort);

    public static BrowserSite? Parse(string origin)
    {
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var url) || url.Scheme != "https" ||
            url.UserInfo.Length != 0 || url.Port < 1) return null;
        var host = (url.HostNameType == UriHostNameType.IPv6 ? url.Host : url.IdnHost).ToLowerInvariant();
        var port = url.IsDefaultPort ? "" : $":{url.Port}";
        return host.Length is > 0 and <= 253 && !host.EndsWith('.') && origin == $"https://{host}{port}"
            ? new BrowserSite(host, origin, !url.IsDefaultPort) : null;
    }

    internal static BrowserSite? FromMessage(JsonObject m, bool legacyHost = false)
    {
        if (Msg.Str(m, "host") is not { } host) return null;
        var origin = Msg.Str(m, "origin");
        if (legacyHost && !m.ContainsKey("origin"))
        {
            host = host.ToLowerInvariant().TrimEnd('.');
            origin = $"https://{host}";
        }
        return origin != null && Parse(origin) is { } site && site.Host == host ? site : null;
    }

    public bool Matches(IEnumerable<string> hosts, IEnumerable<string> origins) =>
        HasExplicitPort ? origins.Contains(Origin) : hosts.Contains(Host);

    /// Website editor input may include a path. Only the HTTPS origin is saved.
    public static BrowserSite? FromWebsite(string input)
    {
        var absolute = input.Contains("://") ? input : $"https://{input}";
        if (!Uri.TryCreate(absolute, UriKind.Absolute, out var url) ||
            (url.Scheme != "http" && url.Scheme != "https") || url.UserInfo.Length != 0) return null;
        var host = url.HostNameType == UriHostNameType.IPv6 ? url.Host : url.IdnHost;
        if (!url.IsDefaultPort)
            return url.Scheme == "https" ? Parse($"https://{host.ToLowerInvariant()}:{url.Port}") : null;
        return Parse($"https://{host.ToLowerInvariant().TrimEnd('.')}");
    }
}

/// A validated `fill_request` from the extension.
public sealed record FillRequest
{
    public enum Kind { Login, Username, Signup, Totp, Identity }

    public required string ReqId { get; init; }
    public required Kind Mode { get; init; }
    /// Normalised host to show in "Fill into <host>?" and to match entries on.
    public required BrowserSite Site { get; init; }
    public string Host => Site.Host;
    public string Origin => Site.Origin;
    public string? Username { get; init; }
    /// 32×32 PNG (≤ 8 KiB) if the extension sent one and it checks out.
    public byte[]? FaviconPng { get; init; }
    /// The login or identity picked in the field dropdown, if any.
    public string? EntryId { get; init; }
    /// "Save new login": what the user typed in the page (signup only).
    public string? Password { get; init; }

    /// Parses and checks a message. The host must agree with the origin.
    public static FillRequest? Parse(JsonObject m)
    {
        if (Msg.Int(m, "v") != 1 || Msg.Str(m, "type") != "fill_request") return null;
        var reqId = Msg.Str(m, "req_id");
        if (string.IsNullOrEmpty(reqId) || reqId.Length > 64) return null;
        Kind? mode = Msg.Str(m, "mode") switch
        {
            "login" => Kind.Login, "username" => Kind.Username, "signup" => Kind.Signup,
            "totp" => Kind.Totp, "identity" => Kind.Identity, _ => null,
        };
        if (mode is null || BrowserSite.FromMessage(m) is not { } site ||
            (site.HasExplicitPort && mode == Kind.Identity)) return null;

        var username = Msg.Str(m, "username");
        var password = mode == Kind.Signup ? Msg.Str(m, "password") : null;
        var entryId = Msg.Str(m, "entry_id");
        byte[]? png = null;
        if (Msg.Str(m, "favicon_png") is { } b64)
        {
            try { png = Convert.FromBase64String(b64); } catch (FormatException) { }
            if (png != null && !IsFavicon(png)) png = null;
        }
        return new FillRequest
        {
            ReqId = reqId,
            Mode = mode.Value,
            Site = site,
            Username = string.IsNullOrEmpty(username) ? null : username,
            Password = !string.IsNullOrEmpty(password) && password.Length <= 1024 ? password : null,
            EntryId = !string.IsNullOrEmpty(entryId) && entryId.Length <= 20 && entryId.All(char.IsAsciiDigit) ? entryId : null,
            FaviconPng = png,
        };
    }

    /// Default name for a new login: the site's main domain without the TLD,
    /// capitalised. "github.com" -> "Github", "app.example.co.uk" -> "Example".
    public string SiteName => SiteNameOf(Host);

    static readonly string[] SecondLevel = { "co", "com", "org", "net", "gov", "gouv", "ac", "edu", "ne", "or" };

    public static string SiteNameOf(string host)
    {
        var labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries).ToList();
        if (labels.Count == 0 || labels[^1].All(char.IsAsciiDigit)) return host; // IP address or empty
        if (labels.Count < 2) return Capitalise(host);
        labels.RemoveAt(labels.Count - 1); // TLD
        if (labels.Count >= 2 && SecondLevel.Contains(labels[^1])) labels.RemoveAt(labels.Count - 1);
        return Capitalise(labels[^1]);
    }

    static string Capitalise(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..];

    /// PNG signature and a 32×32 IHDR (SPEC §10).
    public static bool IsFavicon(byte[] b)
    {
        byte[] sig = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
        if (b.Length < 24 || b.Length > 8 * 1024 || !b.AsSpan(0, 8).SequenceEqual(sig)) return false;
        static int Be(byte[] b, int i) => b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3];
        return Be(b, 16) == 32 && Be(b, 20) == 32;
    }
}

/// A matching login for the field dropdown: no secrets.
public sealed record LoginSummary(string Id, string Name, string? Username)
{
    public JsonObject Message()
    {
        var m = new JsonObject { ["id"] = Id, ["name"] = Name };
        if (Username != null) m["username"] = Username;
        return m;
    }
}

/// What the app answers to a fill request.
public abstract record FillReply
{
    public sealed record Fill(string? Username, string? Password, string? Totp) : FillReply;
    /// Name, email, phone and address for a form, keyed like SPEC §12.2.
    public sealed record Identity(Dictionary<string, string> Fields) : FillReply;
    /// Create Login's password changed before "Fill & Save". Does not end the request.
    public sealed record Preview(string Password) : FillReply;
    public sealed record Cancel : FillReply;
    public sealed record Error(string Code) : FillReply;

    public JsonObject Message(FillRequest req)
    {
        var m = new JsonObject { ["v"] = 1, ["req_id"] = req.ReqId, ["origin"] = req.Origin };
        switch (this)
        {
            case Fill f:
                m["type"] = "fill";
                m["host"] = req.Host;
                if (f.Username != null) m["username"] = f.Username;
                if (f.Password != null) m["password"] = f.Password;
                if (f.Totp != null) m["totp"] = f.Totp;
                break;
            case Identity i:
                m["type"] = "fill";
                m["host"] = req.Host;
                var o = new JsonObject();
                foreach (var (k, v) in i.Fields) o[k] = v;
                m["identity"] = o;
                break;
            case Preview p:
                m["type"] = "fill_preview";
                m["host"] = req.Host;
                m["password"] = p.Password;
                break;
            case Cancel:
                m["type"] = "cancel";
                break;
            case Error e:
                m["type"] = "error";
                m["code"] = e.Code;
                break;
        }
        return m;
    }
}

/// Typed reads from a message, null when absent or of another type.
static class Msg
{
    public static string? Str(JsonObject m, string k) =>
        m[k] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    public static int? Int(JsonObject m, string k) =>
        m[k] is JsonValue v && v.TryGetValue<int>(out var n) ? n : null;
}
