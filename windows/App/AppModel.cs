// UI state, the Windows twin of macos/.../AppModel.swift. Lives on the UI
// thread; every vault call hops to the vault thread.

using System.IO;
using System.Windows;
using System.Windows.Threading;
using NinetyNine.VaultKit;
using NinetyNine.VaultKit.Bridge;

namespace NinetyNine.App;

public enum Screen { NoCard, Setup, Locked, Unlocked, ResettingPiv }

public abstract record Route
{
    public sealed record List : Route;
    public sealed record Detail(string Id) : Route;
    public sealed record Edit(string? Id, int Kind) : Route;
    public sealed record Backup : Route;
    public sealed record Settings : Route;
}

public sealed class AppModel
{
    readonly Vault vault = Vault.Shared;
    readonly Dispatcher ui = Application.Current.Dispatcher;

    public Screen Screen { get; private set; } = Screen.NoCard;
    public Route Route { get; private set; } = new Route.List();
    public CardInfo? SetupCard { get; private set; }
    public List<CardInfo> Cards { get; private set; } = new();
    public List<EntryInfo> Entries { get; private set; } = new();
    public Capacity? Capacity { get; private set; }
    public KnownKeys? KnownKeys { get; private set; }
    public bool Busy { get; private set; }
    public bool TouchPrompt { get; private set; }
    public string? Error { get; set; }
    public string? Toast { get; private set; }
    public PasswordAttempts? PasswordAttempts { get; private set; }
    /// A browser request waiting for the user to pick an entry.
    public FillRequest? Fill { get; private set; }
    public List<EntryInfo> FillMatches { get; private set; } = new();
    public Dictionary<string, byte[]> Icons { get; private set; } = new();
    Action<FillReply>? fillReply;
    Session? session;
    DateTime lastActivity = DateTime.Now;
    readonly List<DispatcherTimer> timers = new();
    public readonly TimeSpan ClipboardClear = TimeSpan.FromSeconds(30);

    /// Raised on the UI thread after any state change; `routeChanged` when the
    /// screen or route changed (the panel then swaps its content).
    public event Action<bool>? Changed;
    public Action ShowPanel = () => { };
    public Action HidePanel = () => { };
    public Action<bool>? LockedChanged;

    void Notify(bool routeChanged = false) => Changed?.Invoke(routeChanged);

    void SetScreen(Screen s)
    {
        if (Screen == s) return;
        Screen = s;
        LockedChanged?.Invoke(s != Screen.Unlocked);
        Notify(true);
    }

    public void Go(Route r)
    {
        Route = r;
        Notify(true);
    }

    // MARK: cards and sessions

    public void Start()
    {
        _ = RefreshCards();
        Every(TimeSpan.FromSeconds(15), CheckIdle);
        // Notice a YubiKey being plugged in.
        Every(TimeSpan.FromSeconds(2), () => { if (Screen == Screen.NoCard && !Busy) _ = RefreshCards(); });
        Microsoft.Win32.SystemEvents.SessionSwitch += (_, e) =>
        {
            if (e.Reason is Microsoft.Win32.SessionSwitchReason.SessionLock or Microsoft.Win32.SessionSwitchReason.ConsoleDisconnect
                or Microsoft.Win32.SessionSwitchReason.RemoteDisconnect)
                ui.BeginInvoke(Lock);
        };
        Microsoft.Win32.SystemEvents.PowerModeChanged += (_, e) =>
        {
            if (e.Mode == Microsoft.Win32.PowerModes.Suspend) ui.BeginInvoke(Lock);
        };
    }

    void Every(TimeSpan t, Action f)
    {
        var timer = new DispatcherTimer { Interval = t };
        timer.Tick += (_, _) => f();
        timer.Start();
        timers.Add(timer);
    }

    bool refreshing;

    public CardInfo? CurrentCard => Screen == Screen.Setup ? SetupCard : Cards.FirstOrDefault(c => c.Id == session?.Reader);

    public async Task RefreshCards(CardInfo? preferred = null)
    {
        if (refreshing) return;
        refreshing = true;
        try
        {
            Cards = await vault.Run(() => { try { return Vault.ListCards(); } catch { return new List<CardInfo>(); } });
            if (session is { } s && Cards.Any(c => c.Id == s.Reader)) return;
            CloseSession();
            if (preferred != null && Cards.FirstOrDefault(c => c.Serial == preferred.Serial) is { } resetCard) Open(resetCard);
            else if (Cards.FirstOrDefault(c => c.HasVault) is { } card) Open(card);
            else if (Cards.FirstOrDefault() is { } empty)
            {
                SetupCard = empty;
                SetScreen(Screen.Setup);
                Notify(true);
            }
            else SetScreen(Screen.NoCard);
        }
        finally { refreshing = false; }
    }

    public void Open(CardInfo card)
    {
        CloseSession();
        if (!card.HasVault)
        {
            SetupCard = card;
            SetScreen(Screen.Setup);
            return;
        }
        try
        {
            var s = Session.Open(card.Id);
            Attach(s);
            SetScreen(Screen.Locked);
            _ = RefreshPasswordAttempts();
        }
        catch (Exception e) { Show(e); }
    }

    void Attach(Session s)
    {
        s.SetRemovalCallback(() => ui.BeginInvoke(CardRemoved));
        s.SetTouchCallback(() => ui.BeginInvoke(() => { TouchPrompt = true; Notify(); }));
        session = s;
    }

    void CloseSession()
    {
        if (session is not { } s) return;
        session = null;
        PasswordAttempts = null;
        Entries = new();
        vault.Post(s.Close);
    }

    public void CardRemoved()
    {
        if (Screen == Screen.ResettingPiv) return;
        // The FFI already locked and wiped the session.
        CancelFill(null, notify: true);
        Icons = new();
        Entries = new();
        Capacity = null;
        KnownKeys = null;
        Route = new Route.List();
        // The connection is dead even if the key is still in (another app
        // reset it), so drop it: RefreshCards then reopens a present key.
        CloseSession();
        if (Screen == Screen.Unlocked) SetScreen(Screen.Locked);
        _ = RefreshCards();
        Notify(true);
    }

    public async void ResetPiv(CardInfo card)
    {
        if (Busy || CurrentCard != card)
        {
            Error = "The selected YubiKey changed. Check the connected key and try again.";
            Notify();
            return;
        }
        var active = session;
        Busy = true;
        Lock();
        Error = null;
        SetScreen(Screen.ResettingPiv);
        Exception? failure = null;
        try
        {
            await vault.Run(() =>
            {
                if (active != null) active.ResetPiv(card.Serial);
                else
                {
                    var temporary = Session.Open(card.Id);
                    try { temporary.ResetPiv(card.Serial); }
                    finally { temporary.Close(); }
                }
            });
        }
        catch (Exception e) { failure = e; }
        CloseSession();
        await RefreshCards(card);
        Busy = false;
        if (failure != null) Show(failure);
        else Flash("YubiKey PIV reset complete");
        Notify(true);
    }

    // MARK: lock / unlock

    public async void Unlock(string passphrase)
    {
        if (session is not { } s || Busy) return;
        Busy = true;
        TouchPrompt = false;
        Error = null;
        Notify();
        try
        {
            await vault.Run(() => s.Unlock(passphrase));
            Route = Fill?.Mode == FillRequest.Kind.Signup ? new Route.Edit(null, EntryKind.Login) : new Route.List();
            SetScreen(Screen.Unlocked);
            Touch();
            await RefreshPasswordAttempts();
            await Reload();
        }
        catch (Exception e)
        {
            Show(e);
            await RefreshPasswordAttempts();
        }
        Busy = false;
        TouchPrompt = false;
        Notify(true);
    }

    public async Task RefreshPasswordAttempts()
    {
        if (session is not { } s) return;
        PasswordAttempts? attempts;
        try { attempts = await vault.Run(s.ReadPasswordAttempts); } catch { attempts = null; }
        if (!ReferenceEquals(session, s)) return;
        PasswordAttempts = attempts;
        Notify();
    }

    public async void Provision(CardInfo card, string passphrase, string label, bool singleBank, byte pinAttempts)
    {
        Busy = true;
        Error = null;
        Notify();
        try
        {
            var s = await vault.Run(() => Session.Provision(card.Id, passphrase, label, singleBank, pinAttempts));
            CloseSession();
            Attach(s);
            Cards = await vault.Run(Vault.ListCards);
            Route = new Route.List();
            SetScreen(Screen.Unlocked);
            Touch();
            await RefreshPasswordAttempts();
            await Reload();
        }
        catch (Exception e) { Show(e); }
        Busy = false;
        Notify(true);
    }

    public async void SetSingleBank(bool singleBank)
    {
        if (session is not { } s || Screen != Screen.Unlocked || Busy) return;
        Busy = true;
        Error = null;
        Touch();
        Notify();
        try
        {
            var updated = await vault.Run(() =>
            {
                s.SetSingleBank(singleBank);
                return s.Capacity();
            });
            if (session != s || Screen != Screen.Unlocked) return;
            Capacity = updated;
            Flash(singleBank ? "Single-bank storage enabled" : "A/B storage enabled");
        }
        catch (VaultException e) when (!singleBank && e.Code == P99Status.Capacity)
        {
            Error = "The vault could not fit in A/B mode.";
        }
        catch (Exception e) { Show(e); }
        finally { Busy = false; Notify(); }
    }

    public void Lock()
    {
        if (session is not { } s) return;
        Entries = new();
        CancelFill(null, notify: true);
        Icons = new();
        Capacity = null;
        KnownKeys = null;
        Route = new Route.List();
        vault.Post(s.Lock);
        if (Screen == Screen.Unlocked) SetScreen(Screen.Locked);
        Notify(true);
    }

    public void Touch() => lastActivity = DateTime.Now;

    void CheckIdle()
    {
        var m = Prefs.Current.AutoLockMinutes;
        if (Screen == Screen.Unlocked && m > 0 && DateTime.Now - lastActivity > TimeSpan.FromMinutes(m)) Lock();
    }

    // MARK: entries

    public async Task Reload()
    {
        if (session is not { } s) return;
        var host = Fill?.Host;
        var png = Fill?.FaviconPng;
        var identity = Fill?.Mode == FillRequest.Kind.Identity;
        try
        {
            var (list, matches, cap, icons) = await vault.Run(() =>
            {
                var list = s.Entries();
                var matches = host != null ? s.Entries(host) : new List<EntryInfo>();
                var cap = s.Capacity();
                if (host != null && png != null) FaviconCache.Store(s, host, png);
                var icons = new Dictionary<string, byte[]>();
                foreach (var h in list.Select(e => e.Hosts.FirstOrDefault()).OfType<string>().Append(host).OfType<string>().Distinct())
                    if (FaviconCache.Load(s, h) is { } b) icons[h] = b;
                return (list, matches, cap, icons);
            });
            Entries = list;
            // Identities fit any site, so an identity fill lists them all.
            FillMatches = Fill is { } request
                ? (identity || request.Site.HasExplicitPort ? list : matches).Where(e => AllowsFill(e, request)).ToList() : new();
            Capacity = cap;
            Icons = icons;
        }
        catch (Exception e) { Show(e); }
        Notify();
    }

    public List<EntryInfo> Filtered(string query)
    {
        var q = query.Trim().ToLowerInvariant();
        if (q.Length == 0) return Entries;
        return Entries.Where(e => e.Name.ToLowerInvariant().Contains(q) || e.Hosts.Any(h => h.Contains(q))
            || (e.Username?.ToLowerInvariant().Contains(q) ?? false)).ToList();
    }

    public EntryInfo? Entry(string id) => Entries.FirstOrDefault(e => e.Id == id);

    public async Task<string?> Reveal(EntryInfo e, int field)
    {
        if (session is not { } s) return null;
        Touch();
        try { return await vault.Run(() => s.Reveal(e.NumericId, field)); }
        catch (Exception ex) { Show(ex); return null; }
    }

    public async Task<(string Code, int SecondsLeft)?> Totp(EntryInfo e)
    {
        if (session is not { } s) return null;
        try { return await vault.Run(() => s.Totp(e.NumericId)); } catch { return null; }
    }

    public async void Copy(EntryInfo e, int field)
    {
        if (await Reveal(e, field) is { } v) CopySecret(v, e.Fields[field].Label ?? FieldKind.Name(e.Fields[field].Kind));
    }

    public async void CopyTotp(EntryInfo e)
    {
        if (await Totp(e) is { } t) CopySecret(t.Code, "One-time code");
    }

    /// Copies, clears the clipboard later, and confirms with a toast.
    public void CopySecret(string v, string what)
    {
        SecureClipboard.Copy(v, ClipboardClear);
        Flash($"{what} copied · clears in {(int)ClipboardClear.TotalSeconds} s");
    }

    /// Copies something that isn't secret (no auto-clear).
    public void CopyPlain(string v, string what)
    {
        SecureClipboard.Copy(v, null);
        Flash($"{what} copied");
    }

    public async Task<bool> Save(EntryDraft draft)
    {
        if (session is not { } s) return false;
        Touch();
        Busy = true;
        Notify();
        try
        {
            var id = await vault.Run(() => s.Upsert(draft));
            // "Fill & Save": the entry is on the card before the page gets it.
            if (draft.Id == null && fillReply is { } reply && Fill is { } req)
            {
                string? Value(int k) => draft.Fields.FirstOrDefault(f => f.Kind == k)?.Value;
                if (req.Mode == FillRequest.Kind.Identity && draft.Kind == EntryKind.Identity)
                {
                    reply(new FillReply.Identity(IdentityFields(draft.Fields.Select(f => (f.Kind, (string?)f.Value)))));
                    EndFill();
                }
                else if ((req.Mode is FillRequest.Kind.Login or FillRequest.Kind.Signup) && draft.Kind == EntryKind.Login &&
                         req.Site.Matches(draft.Hosts, draft.Fields.Where(f => f.Kind == FieldKind.WebsiteOrigin).Select(f => f.Value)))
                {
                    reply(new FillReply.Fill(Value(FieldKind.Username), Value(FieldKind.Password), null));
                    EndFill();
                }
            }
            await Reload();
            Route = new Route.Detail(id.ToString());
            return true;
        }
        catch (Exception e) { Show(e); return false; }
        finally
        {
            Busy = false;
            Notify(true);
        }
    }

    void EndFill()
    {
        Fill = null;
        fillReply = null;
        FillMatches = new();
        HidePanel();
    }

    public async void Delete(EntryInfo e)
    {
        if (session is not { } s) return;
        try
        {
            await vault.Run(() => s.Delete(e.NumericId));
            Route = new Route.List();
            await Reload();
        }
        catch (Exception ex) { Show(ex); }
        Notify(true);
    }

    // MARK: browser fill (SPEC §12.2)

    public void BeginFill(FillRequest request, Action<FillReply> reply)
    {
        CancelFill(null, notify: true);
        Fill = request;
        fillReply = reply;
        FillMatches = new();
        // Picked in the field dropdown: fill that login (if it really is one
        // of this site's logins) or identity without the panel.
        if (request.EntryId is { } id && request.Mode is (FillRequest.Kind.Login or FillRequest.Kind.Username or FillRequest.Kind.Identity)
            && Screen == Screen.Unlocked)
        {
            _ = PickDirect(request, id);
            return;
        }
        if (Screen == Screen.Unlocked)
        {
            Route = request.Mode == FillRequest.Kind.Signup ? new Route.Edit(null, EntryKind.Login) : new Route.List();
            _ = Reload();
        }
        Notify(true);
        ShowPanel();
    }

    async Task PickDirect(FillRequest request, string id)
    {
        var picks = request.Mode == FillRequest.Kind.Identity ? await Identities() : await MatchingLogins(request.Site);
        if (Fill?.ReqId != request.ReqId) return;
        if (picks.FirstOrDefault(e => e.Id == id) is { } e) CompleteFill(e);
        else
        {
            Route = new Route.List();
            await Reload();
            Notify(true);
            ShowPanel();
        }
    }

    /// The logins for `host`, best match first (toolbar dot, field dropdown).
    public async Task<List<EntryInfo>> MatchingLogins(BrowserSite site)
    {
        if (Screen != Screen.Unlocked || session is not { } s) return new();
        try { return (await vault.Run(() => s.Entries(site.HasExplicitPort ? null : site.Host))).Where(e => MatchesLogin(e, site)).ToList(); }
        catch { return new(); }
    }

    static bool MatchesLogin(EntryInfo entry, BrowserSite site) =>
        entry.Kind == EntryKind.Login && site.Matches(entry.Hosts,
            entry.Fields.Where(f => f.Kind == FieldKind.WebsiteOrigin).Select(f => f.Value).OfType<string>());

    public async Task<List<EntryInfo>> Identities()
    {
        if (Screen != Screen.Unlocked || session is not { } s) return new();
        try { return (await vault.Run(() => s.Entries())).Where(e => e.Kind == EntryKind.Identity).ToList(); }
        catch { return new(); }
    }

    /// Create Login for a signup: mirror its password into the page as it changes.
    public void PreviewFill(string password)
    {
        if (Fill?.Mode != FillRequest.Kind.Signup || fillReply is not { } reply || password.Length == 0) return;
        reply(new FillReply.Preview(password));
    }

    /// Drops the pending request; `notify` tells the extension it was cancelled.
    public void CancelFill(string? reqId, bool notify)
    {
        if (Fill is not { } f || (reqId != null && reqId != f.ReqId)) return;
        if (notify) fillReply?.Invoke(new FillReply.Cancel());
        Fill = null;
        fillReply = null;
        FillMatches = new();
        if (Route is Route.Edit { Id: null }) Route = new Route.List();
        Notify(true);
    }

    static bool AllowsFill(EntryInfo entry, FillRequest request) =>
        request.Mode == FillRequest.Kind.Identity ? entry.Kind == EntryKind.Identity :
        MatchesLogin(entry, request.Site)
            && (request.Mode != FillRequest.Kind.Totp || entry.HasTotp);

    /// Sends the chosen entry's credentials to the page and closes the panel.
    public async void CompleteFill(EntryInfo e)
    {
        if (Fill is not { } req || fillReply is not { } reply || !AllowsFill(e, req)) return;
        Fill = null;
        fillReply = null;
        if (req.Mode == FillRequest.Kind.Identity)
            reply(new FillReply.Identity(IdentityFields(e.Fields.Select(f => (f.Kind, f.Value)))));
        else if (req.Mode == FillRequest.Kind.Totp)
            reply(new FillReply.Fill(null, null, (await Totp(e))?.Code));
        else if (req.Mode == FillRequest.Kind.Username)
            reply(new FillReply.Fill(e.Username, null, null));
        else
        {
            var pw = e.Fields.FindIndex(f => f.Kind == FieldKind.Password);
            reply(new FillReply.Fill(e.Username, pw < 0 ? null : await Reveal(e, pw), null));
        }
        FillMatches = new();
        Route = new Route.List();
        Notify(true);
        HidePanel();
    }

    /// An identity's fields as the extension expects them (all non-secret).
    public static Dictionary<string, string> IdentityFields(IEnumerable<(int Kind, string? Value)> fields)
    {
        var keys = new Dictionary<int, string>
        {
            [FieldKind.FirstName] = "first_name", [FieldKind.LastName] = "last_name", [FieldKind.Email] = "email",
            [FieldKind.Phone] = "phone", [FieldKind.Street] = "street", [FieldKind.City] = "city",
            [FieldKind.Postcode] = "postcode", [FieldKind.Region] = "region", [FieldKind.Country] = "country",
        };
        var out_ = new Dictionary<string, string>();
        foreach (var (k, v) in fields)
            if (keys.TryGetValue(k, out var key) && !string.IsNullOrEmpty(v) && !out_.ContainsKey(key)) out_[key] = v;
        return out_;
    }

    // MARK: backup keys

    public async Task LoadKnownKeys()
    {
        if (session is not { } s) return;
        try { KnownKeys = await vault.Run(s.KnownKeys); } catch { }
        Notify();
    }

    /// Plugged-in YubiKeys other than the open one.
    public async Task<List<CardInfo>> OtherCards()
    {
        var reader = session?.Reader;
        try { return (await vault.Run(Vault.ListCards)).Where(c => c.Id != reader).ToList(); }
        catch { return new(); }
    }

    public async Task<bool> CloneTo(CardInfo card, string label, byte pinAttempts)
    {
        if (session is not { } s || Busy) return false;
        Touch();
        Busy = true;
        Error = null;
        Notify();
        try
        {
            await vault.Run(() => s.CloneTo(card.Id, label, pinAttempts));
            await LoadKnownKeys();
            await Reload();
            Flash("Backup key ready");
            return true;
        }
        catch (Exception e) { Show(e); return false; }
        finally { Busy = false; Notify(); }
    }

    public async Task Sync(CardInfo card)
    {
        if (session is not { } s || Busy) return;
        Touch();
        Busy = true;
        TouchPrompt = false;
        Error = null;
        Notify();
        try
        {
            var r = await vault.Run(() => s.SyncWith(card.Id));
            await LoadKnownKeys();
            await Reload();
            Flash(r switch
            {
                SyncResult.InSync => "Already up to date",
                SyncResult.UpdatedOther => "Backup key updated",
                SyncResult.UpdatedThis => "Updated from the backup key",
                _ => "Both keys merged and updated",
            });
        }
        catch (Exception e) { Show(e); }
        finally { Busy = false; TouchPrompt = false; Notify(); }
    }

    // MARK: export / import

    /// Exports an encrypted .99p to `path`. Returns the recovery key to show, once.
    public async Task<(bool Ok, string? RecoveryKey)> ExportBackup(string path, bool withRecoveryKey)
    {
        if (session is not { } s || Busy) return (false, null);
        Touch();
        Busy = true;
        Notify();
        try
        {
            var (file, rk) = await vault.Run(() => s.ExportBackup(withRecoveryKey));
            await File.WriteAllBytesAsync(path, file);
            Flash("Encrypted backup saved");
            return (true, rk);
        }
        catch (Exception e) { Show(e); return (false, null); }
        finally { Busy = false; Notify(); }
    }

    public async Task<bool> ImportBackup(string path, string passphrase, string? recoveryKey)
    {
        if (session is not { } s || Busy) return false;
        Touch();
        Busy = true;
        TouchPrompt = false;
        Error = null;
        Notify();
        try
        {
            var data = await File.ReadAllBytesAsync(path);
            var n = await vault.Run(() => s.ImportBackup(data, passphrase, recoveryKey));
            await Reload();
            Flash($"Merged {n} item{(n == 1 ? "" : "s")} from the backup");
            return true;
        }
        catch (Exception e) { Show(e); return false; }
        finally { Busy = false; TouchPrompt = false; Notify(); }
    }

    public async Task ExportPlain(string path, PlainFormat format)
    {
        if (session is not { } s || Busy) return;
        Touch();
        Busy = true;
        Notify();
        try
        {
            var data = await vault.Run(() => s.ExportPlain(format));
            try { await File.WriteAllBytesAsync(path, data); } finally { Array.Clear(data); }
            Flash("Plaintext saved. Delete it when done");
        }
        catch (Exception e) { Show(e); }
        finally { Busy = false; Notify(); }
    }

    public async Task<ImportResult?> ImportFile(string path, string? bitwardenPassword = null)
    {
        if (session is not { } s || Busy) return null;
        Touch();
        Busy = true;
        Error = null;
        Notify();
        try
        {
            var data = bitwardenPassword == null
                ? await File.ReadAllBytesAsync(path)
                : await ReadBitwardenExport(path);
            try
            {
                var r = await vault.Run(() => bitwardenPassword == null
                    ? s.ImportPlain(data)
                    : s.ImportBitwarden(data, bitwardenPassword));
                await Reload();
                return r;
            }
            finally { Array.Clear(data); }
        }
        catch (Exception e) { Show(e); return null; }
        finally { Busy = false; Notify(); }
    }

    static async Task<byte[]> ReadBitwardenExport(string path)
    {
        await using var file = File.OpenRead(path);
        long size = file.Length;
        if (size > 16 * 1024 * 1024) throw new InvalidDataException("Bitwarden JSON files must be at most 16 MiB.");
        var data = new byte[(int)size];
        try
        {
            await file.ReadExactlyAsync(data);
            return data;
        }
        catch
        {
            Array.Clear(data);
            throw;
        }
    }

    /// The short confirmation at the bottom of the panel.
    public void Flash(string msg, double seconds = 2.5)
    {
        Toast = msg;
        Notify();
        _ = Task.Delay(TimeSpan.FromSeconds(seconds)).ContinueWith(_ => ui.BeginInvoke(() =>
        {
            if (Toast == msg) { Toast = null; Notify(); }
        }));
    }

    public void Show(Exception e)
    {
        Error = e.Message;
        Notify();
        if (e is VaultException { IsCardRemoved: true } or VaultException { IsLocked: true }) CardRemoved();
    }
}
