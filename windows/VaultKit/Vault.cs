// C# wrapper over the C ABI (SPEC §11), the Windows twin of macos/Sources/VaultKit.
// Every call goes through one worker thread: a session is not thread-safe, and
// unlock/save block (touch, APDUs), so they never run on the UI thread.

using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NinetyNine.VaultKit;

public sealed class VaultException : Exception
{
    public P99Status Code { get; }
    public string Detail { get; }

    internal VaultException(P99Status code) : base(Describe(code, LastError()))
    {
        Code = code;
        Detail = LastError();
    }

    static string LastError()
    {
        Native.p99_last_error(out var b);
        return Vault.TakeString(b);
    }

    public bool IsCardRemoved => Code == P99Status.CardRemoved;
    public bool IsLocked => Code == P99Status.Locked;
    public bool IsWrongPin => Code == P99Status.WrongPin;

    static string Describe(P99Status code, string detail) => code switch
    {
        P99Status.CardRemoved => "The YubiKey was removed.",
        P99Status.Capacity => detail.Length == 0 ? "This save exceeds the vault’s storage limit." : detail,
        P99Status.MgmtKey => "This YubiKey has a custom PIV management key.",
        P99Status.Decrypt => "Wrong master password, or a different YubiKey.",
        P99Status.NoVault => "No vault on this YubiKey.",
        P99Status.Locked => "The vault is locked.",
        P99Status.TouchTimeout => "No touch. Tap the YubiKey when it blinks.",
        P99Status.WrongPin => "Wrong master password.",
        P99Status.PinBlocked => "This YubiKey is blocked and can no longer open its vault.",
        P99Status.Invalid => InvalidText(detail),
        _ => detail.Length == 0 ? $"YubiKey error ({(uint)code})." : $"YubiKey error: {detail}.",
    };

    static string InvalidText(string detail)
    {
        var d = detail.Replace("invalid argument: ", "");
        return d.Length == 0 ? "That input was not accepted." : char.ToUpperInvariant(d[0]) + d[1..] + ".";
    }
}

public sealed record PasswordAttempts(int Remaining, int? Limit)
{
    public bool IsLowerBound => Limit == null && Remaining == 15;
}

// MARK: JSON shapes (snake_case, as the FFI writes them)

public sealed record CardInfo(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("serial")] uint Serial,
    [property: JsonPropertyName("has_vault")] bool HasVault,
    [property: JsonPropertyName("mock")] bool? Mock);

public sealed record FieldInfo(
    [property: JsonPropertyName("kind")] int Kind,
    [property: JsonPropertyName("secret")] bool Secret,
    [property: JsonPropertyName("label")] string? Label,
    [property: JsonPropertyName("value")] string? Value);

public sealed record EntryInfo(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("kind")] int Kind,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("hosts")] List<string> Hosts,
    [property: JsonPropertyName("username")] string? Username,
    [property: JsonPropertyName("has_totp")] bool HasTotp,
    [property: JsonPropertyName("updated_at")] uint UpdatedAt,
    [property: JsonPropertyName("fields")] List<FieldInfo> Fields)
{
    public ulong NumericId => ulong.TryParse(Id, out var n) ? n : 0;
}

public sealed record Capacity(
    [property: JsonPropertyName("used")] int Used,
    [property: JsonPropertyName("capacity")] int Total,
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("revision")] ulong Revision,
    [property: JsonPropertyName("updated_at")] uint UpdatedAt);

public sealed record KnownKey(
    [property: JsonPropertyName("serial")] uint Serial,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("last_synced_rev")] ulong LastSyncedRev,
    [property: JsonPropertyName("this")] bool This);

public sealed record KnownKeys(
    [property: JsonPropertyName("revision")] ulong Revision,
    [property: JsonPropertyName("keys")] List<KnownKey> Keys)
{
    /// The key has missed saves made on this one since it was last synced.
    public bool IsBehind(KnownKey k) => !k.This && k.LastSyncedRev < Revision;
}

public sealed record ImportSkipped(
    [property: JsonPropertyName("line")] int Line,
    [property: JsonPropertyName("reason")] string Reason);

public sealed record ImportResult(
    [property: JsonPropertyName("imported")] int Imported,
    [property: JsonPropertyName("skipped")] List<ImportSkipped> Skipped);

public enum SyncResult : uint { InSync = 0, UpdatedOther = 1, UpdatedThis = 2, Merged = 3 }

public enum PlainFormat : uint { Csv = 0, Json = 1 }

/// SPEC §11.3.
public sealed class EntryDraft
{
    public sealed record Field(
        [property: JsonPropertyName("kind")] int Kind,
        [property: JsonPropertyName("label"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Label,
        [property: JsonPropertyName("value")] string Value);

    [JsonPropertyName("id")] public string? Id { get; set; }
    [JsonPropertyName("kind")] public int Kind { get; set; }
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("hosts")] public List<string> Hosts { get; set; } = new();
    [JsonPropertyName("fields")] public List<Field> Fields { get; set; } = new();
}

public static class FieldKind
{
    public const int Username = 0x01, Password = 0x02, Totp = 0x03, CardNumber = 0x04, CardExpiry = 0x05,
        CardCvv = 0x06, CardHolder = 0x07, Pin = 0x08, Note = 0x09, CustomText = 0x10, CustomSecret = 0x11,
        FirstName = 0x20, LastName = 0x21, Email = 0x22, Phone = 0x23, Street = 0x24, City = 0x25,
        Postcode = 0x26, Region = 0x27, Country = 0x28, WebsiteOrigin = 0x29;

    public static string Name(int k) => k switch
    {
        Username => "Username",
        Password => "Password",
        Totp => "One-time code",
        CardNumber => "Card number",
        CardExpiry => "Expiry (YYYY-MM)",
        CardCvv => "CVV",
        CardHolder => "Cardholder",
        Pin => "PIN",
        Note => "Note",
        FirstName => "First name",
        LastName => "Last name",
        Email => "Email",
        Phone => "Phone",
        Street => "Address",
        City => "City",
        Postcode => "Postcode",
        Region => "State / region",
        Country => "Country",
        WebsiteOrigin => "Website",
        _ => "Field",
    };

    public static bool IsSecret(int k) => k is Password or Totp or CardNumber or CardCvv or Pin or Note or CustomSecret;
}

public static class EntryKind
{
    public const int Login = 1, Card = 2, Note = 3, Custom = 4, Identity = 5;

    public static string Name(int k) => k switch
    {
        Login => "Login", Card => "Card", Note => "Secure note", Custom => "Other", Identity => "Identity", _ => "Item",
    };
}

public static class PasswordClass
{
    public const uint Lower = 1, Upper = 2, Digits = 4, Symbols = 8;
}

/// The single owner of FFI calls: one worker thread, in order.
public sealed class Vault
{
    public static readonly Vault Shared = new();
    readonly BlockingCollection<Action> queue = new();

    Vault()
    {
        var t = new Thread(() => { foreach (var a in queue.GetConsumingEnumerable()) a(); })
        {
            IsBackground = true,
            Name = "99p-vault",
        };
        t.Start();
    }

    /// Runs `f` on the vault thread.
    public Task<T> Run<T>(Func<T> f)
    {
        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        queue.Add(() =>
        {
            try { tcs.SetResult(f()); } catch (Exception e) { tcs.SetException(e); }
        });
        return tcs.Task;
    }

    public Task Run(Action f) => Run(() => { f(); return true; });

    /// Queues `f` without waiting (closing and locking sessions).
    public void Post(Action f) => queue.Add(() => { try { f(); } catch { } });

    // MARK: helpers shared with Session

    internal static void Check(P99Status s)
    {
        if (s != P99Status.Ok) throw new VaultException(s);
    }

    /// Copies a Rust buffer out and frees it (Rust zeroizes its copy).
    internal static byte[] Take(P99Buf b)
    {
        try
        {
            if (b.Ptr == IntPtr.Zero) return Array.Empty<byte>();
            var a = new byte[(int)b.Len];
            Marshal.Copy(b.Ptr, a, 0, a.Length);
            return a;
        }
        finally { Native.p99_buf_free(b); }
    }

    internal static string TakeString(P99Buf b)
    {
        var a = Take(b);
        var s = Encoding.UTF8.GetString(a);
        Array.Clear(a);
        return s;
    }

    internal static T TakeJson<T>(P99Buf b) => JsonSerializer.Deserialize<T>(Take(b))!;

    /// NFC-normalised UTF-8 (SPEC §5.1), wiped after `f`.
    internal static unsafe T WithPassphrase<T>(string pass, Func<IntPtr, nuint, T> f)
    {
        var bytes = Encoding.UTF8.GetBytes(pass.Normalize(NormalizationForm.FormC));
        try
        {
            fixed (byte* p = bytes) return f((IntPtr)p, (nuint)bytes.Length);
        }
        finally { Array.Clear(bytes); }
    }

    // MARK: no session needed

    public static void EnableMock(uint cards, bool demo, uint touchMs) =>
        Check(Native.p99_mock_enable(cards, demo ? 1u : 0u, touchMs));

    public static void SetMockPresent(string reader, bool present) => Check(Native.p99_mock_set_present(reader, present));

    public static List<CardInfo> ListCards()
    {
        Check(Native.p99_list_cards(out var b));
        return TakeJson<List<CardInfo>>(b);
    }

    public static string Password(int length, uint flags)
    {
        Check(Native.p99_gen_password((uint)length, flags, out var b));
        return TakeString(b);
    }

    public static string Passphrase(int words, char separator = '-')
    {
        Check(Native.p99_gen_passphrase((uint)words, (byte)separator, out var b));
        return TakeString(b);
    }
}

/// One open card. Close it with `Close()` on the vault thread.
public sealed unsafe class Session
{
    readonly IntPtr ptr;
    public string Reader { get; }
    // Kept alive while Rust holds the function pointers.
    P99TouchFn? touchFn;
    P99RemovalFn? removalFn;

    Session(IntPtr p, string reader) { ptr = p; Reader = reader; }

    public static Session Open(string reader)
    {
        Vault.Check(Native.p99_open(reader, out var p));
        return new Session(p, reader);
    }

    public static Session Provision(string reader, string passphrase, string label, bool singleBank = false,
        byte pinAttempts = byte.MaxValue)
    {
        IntPtr s = IntPtr.Zero;
        Vault.WithPassphrase(passphrase, (b, n) =>
        {
            Vault.Check(Native.p99_provision_with_options(reader, (byte*)b, n, label, singleBank, pinAttempts, out s));
            return true;
        });
        return new Session(s, reader);
    }

    public void Unlock(string passphrase) =>
        Vault.WithPassphrase(passphrase, (b, n) => { Vault.Check(Native.p99_unlock(ptr, (byte*)b, n)); return true; });

    public int PinTriesLeft()
    {
        Vault.Check(Native.p99_pin_tries(ptr, out var n));
        return (int)n;
    }

    public PasswordAttempts ReadPasswordAttempts()
    {
        Vault.Check(Native.p99_pin_attempts(ptr, out var left, out var limit));
        return new PasswordAttempts((int)left, limit == 0 ? null : (int)limit);
    }

    public void Lock() => Native.p99_lock(ptr);
    public void ResetPiv(uint expectedSerial) => Vault.Check(Native.p99_reset_piv(ptr, expectedSerial));
    public void Close() => Native.p99_close(ptr);
    public bool IsUnlocked => Native.p99_is_unlocked(ptr);

    /// `f` runs on the vault thread, right before the card waits for a touch.
    public void SetTouchCallback(Action f)
    {
        touchFn = _ => f();
        Native.p99_set_touch_callback(ptr, touchFn, IntPtr.Zero);
    }

    /// `f` runs on the PC/SC watcher thread after the session was locked.
    public void SetRemovalCallback(Action f)
    {
        removalFn = (_, _) => f();
        Native.p99_set_removal_callback(ptr, removalFn, IntPtr.Zero);
    }

    public List<EntryInfo> Entries(string? host = null)
    {
        Vault.Check(Native.p99_list_entries(ptr, host, out var b));
        return Vault.TakeJson<List<EntryInfo>>(b);
    }

    public string Reveal(ulong id, int field)
    {
        Vault.Check(Native.p99_reveal_field(ptr, id, (uint)field, out var b));
        return Vault.TakeString(b);
    }

    public (string Code, int SecondsLeft) Totp(ulong id)
    {
        var now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Vault.Check(Native.p99_totp_now(ptr, id, now, out var b, out var left));
        return (Vault.TakeString(b), (int)left);
    }

    public ulong Upsert(EntryDraft draft)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(draft);
        try
        {
            fixed (byte* p = json)
            {
                Vault.Check(Native.p99_upsert_entry(ptr, p, (nuint)json.Length, out var id));
                return id;
            }
        }
        finally { Array.Clear(json); }
    }

    public void Delete(ulong id) => Vault.Check(Native.p99_delete_entry(ptr, id));

    public Capacity Capacity()
    {
        Vault.Check(Native.p99_capacity(ptr, out var b));
        return Vault.TakeJson<Capacity>(b);
    }

    public void SetSingleBank(bool singleBank) => Vault.Check(Native.p99_set_single_bank(ptr, singleBank));

    // MARK: favicons (SPEC §10)

    public string FaviconName(string host)
    {
        Vault.Check(Native.p99_favicon_name(ptr, host, out var b));
        return Vault.TakeString(b);
    }

    public byte[] FaviconSeal(string host, byte[] png)
    {
        fixed (byte* p = png)
        {
            Vault.Check(Native.p99_favicon_seal(ptr, host, p, (nuint)png.Length, out var b));
            return Vault.Take(b);
        }
    }

    public byte[] FaviconOpen(string host, byte[] blob)
    {
        fixed (byte* p = blob)
        {
            Vault.Check(Native.p99_favicon_open(ptr, host, p, (nuint)blob.Length, out var b));
            return Vault.Take(b);
        }
    }

    // MARK: backup keys

    public KnownKeys KnownKeys()
    {
        Vault.Check(Native.p99_known_keys(ptr, out var b));
        return Vault.TakeJson<KnownKeys>(b);
    }

    public void CloneTo(string reader, string label, byte pinAttempts = byte.MaxValue) =>
        Vault.Check(Native.p99_clone_to_with_pin_attempts(ptr, reader, label, pinAttempts));

    public SyncResult SyncWith(string reader)
    {
        Vault.Check(Native.p99_sync_with(ptr, reader, out var r));
        return r <= 3 ? (SyncResult)r : SyncResult.Merged;
    }

    // MARK: export / import

    /// Encrypted `.99p`; the recovery key is returned only once.
    public (byte[] File, string? RecoveryKey) ExportBackup(bool withRecoveryKey)
    {
        Vault.Check(Native.p99_export_backup(ptr, withRecoveryKey, out var f, out var r));
        var file = Vault.Take(f);
        var key = r.Ptr == IntPtr.Zero ? null : Vault.TakeString(r);
        return (file, key);
    }

    public int ImportBackup(byte[] file, string passphrase, string? recoveryKey)
    {
        fixed (byte* fp = file)
        {
            var p = (IntPtr)fp;
            return Vault.WithPassphrase(passphrase, (b, n) =>
            {
                Vault.Check(Native.p99_import_backup(ptr, (byte*)p, (nuint)file.Length, (byte*)b, n, recoveryKey, out var count));
                return (int)count;
            });
        }
    }

    /// Every secret in the clear. Callers warn first.
    public byte[] ExportPlain(PlainFormat format)
    {
        Vault.Check(Native.p99_export_plain(ptr, (uint)format, out var b));
        return Vault.Take(b);
    }

    public ImportResult ImportPlain(byte[] data)
    {
        fixed (byte* p = data)
        {
            Vault.Check(Native.p99_import_plain(ptr, p, (nuint)data.Length, out var b));
            return Vault.TakeJson<ImportResult>(b);
        }
    }

    public ImportResult ImportBitwarden(byte[] data, string exportPassword)
    {
        var password = Encoding.UTF8.GetBytes(exportPassword);
        try
        {
            fixed (byte* p = data, pass = password)
            {
                Vault.Check(Native.p99_import_bitwarden(ptr, p, (nuint)data.Length, pass, (nuint)password.Length, out var b));
                return Vault.TakeJson<ImportResult>(b);
            }
        }
        finally { Array.Clear(password); }
    }
}
