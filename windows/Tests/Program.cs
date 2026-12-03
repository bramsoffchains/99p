// VaultKit tests: the C ABI over mock YubiKeys, bridge messages, the named
// pipe server end to end, and the native host manifest. Exit code 1 on failure.

using System.IO.Pipes;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using NinetyNine.VaultKit;
using NinetyNine.VaultKit.Bridge;

var failed = 0;
var tests = new (string Name, Action Body)[]
{
    ("vault over mock cards", VaultOverMocks),
    ("wrong passphrase and provisioning", WrongPinAndProvision),
    ("password-protected Bitwarden import", BitwardenImport),
    ("generators", Generators),
    ("fill request parsing", FillRequestParsing),
    ("site names and favicons", SiteNamesAndFavicons),
    ("bridge server over a named pipe", BridgeEndToEnd),
    ("native host manifest and registry", NativeHostInstall),
};
foreach (var (name, body) in tests)
{
    try
    {
        body();
        Console.WriteLine($"ok   {name}");
    }
    catch (Exception e)
    {
        failed++;
        Console.WriteLine($"FAIL {name}: {e}");
    }
}
Console.WriteLine(failed == 0 ? $"all {tests.Length} passed" : $"{failed} of {tests.Length} failed");
return failed == 0 ? 0 : 1;

static void Assert(bool ok, string what)
{
    if (!ok) throw new Exception("assertion failed: " + what);
}

static void Throws(P99Status code, Action f)
{
    try { f(); }
    catch (VaultException e) when (e.Code == code) { return; }
    throw new Exception($"expected {code}");
}

static void VaultOverMocks()
{
    Vault.EnableMock(2, demo: true, touchMs: 0);
    var cards = Vault.ListCards();
    var demo = cards.First(c => c.Id == "mock:0");
    Assert(demo.HasVault && demo.Mock == true, "demo card has a vault");
    Assert(cards.Any(c => c.Id == "mock:1" && !c.HasVault), "second card is empty");

    var s = Session.Open(demo.Id);
    Assert(!s.IsUnlocked, "opens locked");
    Assert(s.PinTriesLeft() == 255, "fresh PIN counter");
    var touched = false;
    s.SetTouchCallback(() => touched = true);
    s.Unlock("correct horse battery staple");
    Assert(s.IsUnlocked && touched, "unlocked after a touch");

    var all = s.Entries();
    var gh = all.Single(e => e.Name == "GitHub");
    Assert(gh.Username == "octocat" && gh.HasTotp, "GitHub login listed");
    Assert(gh.Fields.All(f => !f.Secret || f.Value == null), "no secret in the listing");
    var pw = gh.Fields.FindIndex(f => f.Kind == FieldKind.Password);
    Assert(s.Reveal(gh.NumericId, pw) == "correct-horse-battery", "reveal password");
    var (code, left) = s.Totp(gh.NumericId);
    Assert(code.Length == 6 && left is > 0 and <= 30, "TOTP code");
    Assert(s.Entries("github.com").Any(e => e.Id == gh.Id), "host match");

    var id = s.Upsert(new EntryDraft
    {
        Kind = EntryKind.Login, Name = "Example", Hosts = { "example.com" },
        Fields = { new(FieldKind.Username, null, "ada@example.com"), new(FieldKind.Password, null, "pw-1") },
    });
    var added = s.Entries().Single(e => e.NumericId == id);
    Assert(added.Hosts.SequenceEqual(new[] { "example.com" }), "saved hosts");
    s.Delete(id);
    Assert(s.Entries().All(e => e.NumericId != id), "deleted");

    var cap = s.Capacity();
    Assert(cap.Used > 0 && cap.Used <= cap.Total, "capacity");
    var keys = s.KnownKeys();
    Assert(keys.Keys.Count == 1 && keys.Keys[0].This, "one known key");

    var (file, rk) = s.ExportBackup(withRecoveryKey: true);
    Assert(file.Length > 0 && !string.IsNullOrEmpty(rk), "encrypted export with recovery key");
    var csv = Encoding.UTF8.GetString(s.ExportPlain(PlainFormat.Csv));
    Assert(csv.Contains("github.com"), "CSV export");

    // Pulling the key locks the session and fires the callback.
    var removed = new ManualResetEventSlim();
    s.SetRemovalCallback(() => removed.Set());
    Vault.SetMockPresent(demo.Id, false);
    Assert(removed.Wait(2000) && !s.IsUnlocked, "removal locks and calls back");
    Vault.SetMockPresent(demo.Id, true);
    s.Close();
}

static void WrongPinAndProvision()
{
    var s = Session.Open("mock:0");
    Throws(P99Status.WrongPin, () => s.Unlock("not it"));
    Assert(s.PinTriesLeft() == 254, "one try used");
    s.Unlock("correct horse battery staple"); // resets the counter
    s.Close();

    const string passphrase = "Tr0ub4dor & 3";
    var fresh = Session.Provision("mock:1", passphrase, "Backup", singleBank: true);
    Assert(fresh.IsUnlocked && fresh.Entries().Count == 0, "new vault is empty and unlocked");
    Assert(fresh.Capacity().Mode == "single", "new vault uses single-bank storage");
    fresh.SetSingleBank(false);
    fresh.Lock();
    fresh.Unlock(passphrase);
    Assert(fresh.Capacity().Mode == "ab", "updated storage mode survives unlock");
    fresh.Close();
    Assert(Vault.ListCards().Single(c => c.Id == "mock:1").HasVault, "provisioned card has a vault");
}

static void Generators()
{
    var pw = Vault.Password(24, PasswordClass.Lower | PasswordClass.Upper | PasswordClass.Digits);
    Assert(pw.Length == 24 && pw.All(char.IsAsciiLetterOrDigit), "password");
    var words = Vault.Passphrase(5);
    Assert(words.Split('-').Length == 5, "passphrase");
    Throws(P99Status.Invalid, () => Vault.Password(2, PasswordClass.Lower));
}

static void BitwardenImport()
{
    var s = Session.Open("mock:1");
    try
    {
        s.Unlock("Tr0ub4dor & 3");
        var data = File.ReadAllBytes(Path.Combine("crates", "core", "tests", "fixtures", "bitwarden-pbkdf2.json"));
        var result = s.ImportBitwarden(data, "demo export cafe\u0301 ");
        Assert(result.Imported == 1, "encrypted Bitwarden export imported");
        Assert(s.Entries("example.com").Single().Username == "alice@example.com", "imported login");
    }
    finally { s.Close(); }
}

static JsonObject Obj(string json) => (JsonObject)JsonNode.Parse(json)!;

static void FillRequestParsing()
{
    var ok = FillRequest.Parse(Obj("""{"v":1,"type":"fill_request","req_id":"r1","mode":"login","host":"github.com","origin":"https://github.com","username":"","entry_id":"7"}"""));
    Assert(ok is { Host: "github.com", Mode: FillRequest.Kind.Login, Username: null, EntryId: "7" }, "valid login request");
    Assert(FillRequest.Parse(Obj("""{"v":1,"type":"fill_request","req_id":"r1","mode":"login","host":"evil.example","origin":"https://github.com"}""")) == null, "host must match origin");
    Assert(FillRequest.Parse(Obj("""{"v":1,"type":"fill_request","req_id":"r1","mode":"login","host":"github.com","origin":"file:///etc"}""")) == null, "HTTPS only");
    foreach (var origin in new[] { "http://example.com", "https://example.com:443", "https://example.com:0",
                                   "https://example.com:65536", "https://example.com.", "https://example.com/login" })
    {
        var msg = Obj("""{"v":1,"type":"fill_request","req_id":"r1","mode":"login","host":"example.com"}""");
        msg["origin"] = origin;
        Assert(FillRequest.Parse(msg) == null, "canonical HTTPS origin required");
    }
    var firstStep = Obj("""{"v":1,"type":"fill_request","req_id":"r1","mode":"username","host":"github.com","origin":"https://github.com:8443"}""");
    var site = FillRequest.Parse(firstStep)?.Site;
    Assert(site is { HasExplicitPort: true } && site.Matches([], ["https://github.com:8443"]), "exact HTTPS origin allowed");
    Assert(!site!.Matches(["github.com"], ["https://github.com:8444"]), "default and different ports excluded");
    Assert(!ok!.Site.Matches([], ["https://github.com:8443"]), "custom origin does not authorise port 443");
    Assert(BrowserSite.FromWebsite("https://github.com:8443/login")?.Website == "https://github.com:8443", "saved origin");
    Assert(BrowserSite.FromWebsite("http://github.com:8443") == null, "custom port requires HTTPS");
    firstStep["mode"] = "identity";
    Assert(FillRequest.Parse(firstStep) == null, "identity fills remain on the default port");
    Assert(FillRequest.Parse(Obj("""{"v":1,"type":"fill_request","req_id":"r1","mode":"steal","host":"github.com","origin":"https://github.com"}""")) == null, "known modes only");
    var login = FillRequest.Parse(Obj("""{"v":1,"type":"fill_request","req_id":"r1","mode":"login","host":"a.com","origin":"https://a.com","password":"x","entry_id":"7a"}"""));
    Assert(login is { Password: null, EntryId: null }, "password only for signup, numeric entry ids only");
    var signup = FillRequest.Parse(Obj("""{"v":1,"type":"fill_request","req_id":"r1","mode":"signup","host":"a.com","origin":"https://a.com","password":"typed"}"""));
    Assert(signup?.Password == "typed", "signup keeps the typed password");

    var req = ok!;
    var fill = new FillReply.Fill("alice", "pw", null).Message(req);
    Assert(fill.ToJsonString() == """{"v":1,"req_id":"r1","origin":"https://github.com","type":"fill","host":"github.com","username":"alice","password":"pw"}""", fill.ToJsonString());
    var id = new FillReply.Identity(new() { ["email"] = "ada@example.com" }).Message(req);
    Assert(id["identity"]!["email"]!.GetValue<string>() == "ada@example.com", "identity reply");
    Assert(new FillReply.Cancel().Message(req)["type"]!.GetValue<string>() == "cancel", "cancel reply");
}

static void SiteNamesAndFavicons()
{
    Assert(FillRequest.SiteNameOf("github.com") == "Github", "github");
    Assert(FillRequest.SiteNameOf("app.example.co.uk") == "Example", "co.uk");
    Assert(FillRequest.SiteNameOf("127.0.0.1") == "127.0.0.1", "IP");
    Assert(FillRequest.SiteNameOf("localhost") == "Localhost", "single label");
    var png = new byte[24];
    new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }.CopyTo(png, 0);
    png[19] = 32; png[23] = 32;
    Assert(FillRequest.IsFavicon(png), "32x32 PNG");
    png[23] = 64;
    Assert(!FillRequest.IsFavicon(png), "64 high is refused");
}

static void BridgeEndToEnd()
{
    const string ext = "bjppeeoihhidakjbpmbpmhcddcebiieg";
    var name = $"p99-test-{Environment.ProcessId}";
    var app = new FakeApp();
    var server = new BridgeServer(name) { AllowedExtensionIds = { ext }, Delegate = app };
    server.Start();
    Assert(ThrowsAny(() => new BridgeServer(name).Start()), "a second server cannot take the name");

    using (var c = new NamedPipeClientStream(".", name, PipeDirection.InOut))
    {
        c.Connect(2000);
        var conn = new BridgeConnection(c);
        conn.Send(Obj($$"""{"v":1,"type":"bridge_hello","bridge_version":"t","caller_origin":"chrome-extension://{{ext}}/"}"""));
        conn.Send(Obj("""{"v":1,"type":"hello","ext_version":"1"}"""));
        var hello = conn.Receive()!;
        Assert(hello["type"]!.GetValue<string>() == "hello" && hello["locked"]!.GetValue<bool>() == false, "hello");

        conn.Send(Obj("""{"v":1,"type":"open","req_id":"o1"}"""));
        var opened = conn.Receive()!;
        Assert(opened["type"]!.GetValue<string>() == "opened" && opened["req_id"]!.GetValue<string>() == "o1"
            && opened.Count == 3, "open acknowledges without credentials");

        conn.Send(Obj("""{"v":1,"type":"has_match","req_id":"m1","host":"GitHub.com"}"""));
        var m = conn.Receive()!;
        Assert(m["match"]!.GetValue<bool>() && m["logins"]!.AsArray().Count == 1 && app.LastHost == "github.com", "has_match");

        conn.Send(Obj("""{"v":1,"type":"fill_request","req_id":"r1","mode":"signup","host":"github.com","origin":"https://github.com"}"""));
        var preview = conn.Receive()!;
        var fill = conn.Receive()!;
        Assert(preview["type"]!.GetValue<string>() == "fill_preview", "preview first");
        Assert(fill["type"]!.GetValue<string>() == "fill" && fill["password"]!.GetValue<string>() == "s3cret", "then the fill");

        conn.Send(Obj("""{"v":1,"type":"fill_request","req_id":"r2","mode":"login","host":"evil.example","origin":"https://github.com"}"""));
        Assert(conn.Receive()!["code"]!.GetValue<string>() == "bad_request", "mismatched host refused");

        conn.Send(Obj("""{"v":1,"type":"generate","req_id":"g1"}"""));
        Assert(conn.Receive()!["password"]!.GetValue<string>() == "generated", "generate");

        conn.Send(Obj("""{"v":1,"type":"cancel","req_id":"r9"}"""));
        conn.Send(Obj("""{"v":1,"type":"nope"}"""));
        Assert(conn.Receive()!["code"]!.GetValue<string>() == "unknown_type", "unknown type");
        Assert(app.Cancelled == "r9", "cancel reaches the app");
    }

    // An extension id that is not allowed is dropped right after its hello.
    using (var c = new NamedPipeClientStream(".", name, PipeDirection.InOut))
    {
        c.Connect(2000);
        var conn = new BridgeConnection(c);
        conn.Send(Obj("""{"v":1,"type":"bridge_hello","caller_origin":"chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"}"""));
        conn.Send(Obj("""{"v":1,"type":"hello"}"""));
        Assert(conn.Receive() == null, "foreign extension dropped");
    }
    // The real Rust bridge, as Chrome runs it: native-endian frames on stdio.
    var bridge = FindBridge();
    if (bridge != null)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(bridge, $"chrome-extension://{ext}/")
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, UseShellExecute = false,
        };
        psi.Environment["P99_BRIDGE_SOCK"] = $@"\\.\pipe\{name}";
        using var p = System.Diagnostics.Process.Start(psi)!;
        var chrome = new BridgeConnection(new DuplexStream(p.StandardOutput.BaseStream, p.StandardInput.BaseStream));
        chrome.Send(Obj("""{"v":1,"type":"has_match","req_id":"m2","host":"github.com"}"""));
        chrome.Send(Obj("""{"v":1,"type":"fill_request","req_id":"r3","mode":"signup","host":"github.com","origin":"https://github.com"}"""));
        Assert(chrome.Receive()!["req_id"]!.GetValue<string>() == "m2", "has_match through the bridge");
        Assert(chrome.Receive()!["type"]!.GetValue<string>() == "fill_preview", "preview through the bridge");
        Assert(chrome.Receive()!["password"]!.GetValue<string>() == "s3cret", "fill through the bridge");
        p.StandardInput.Close();
        Assert(p.WaitForExit(5000) && p.ExitCode == 0, "bridge exits when Chrome hangs up");
    }
    else Console.WriteLine("     (99p-bridge.exe not built: skipped the Rust bridge leg)");
    server.Stop();
}

static string? FindBridge()
{
    for (var d = new DirectoryInfo(AppContext.BaseDirectory); d != null; d = d.Parent)
    {
        var p = Path.Combine(d.FullName, "target", "debug", "99p-bridge.exe");
        if (File.Exists(p)) return p;
    }
    return null;
}

static bool ThrowsAny(Action f)
{
    try { f(); return false; } catch { return true; }
}

static void NativeHostInstall()
{
    var json = NativeHost.Json(@"C:\99p\99p-bridge.exe", new[] { "bbb", "aaa" });
    var m = Obj(json);
    Assert(m["name"]!.GetValue<string>() == "app.99passwords.bridge" && m["type"]!.GetValue<string>() == "stdio", "manifest");
    Assert(m["allowed_origins"]!.AsArray().Select(n => n!.GetValue<string>()).SequenceEqual(new[] { "chrome-extension://aaa/", "chrome-extension://bbb/" }), "sorted origins");

    var dir = Path.Combine(Path.GetTempPath(), $"p99-host-{Environment.ProcessId}");
    const string root = @"Software\99passwords-tests\NativeMessagingHosts";
    try
    {
        var path = NativeHost.Install(new[] { "aaa" }, @"C:\99p\99p-bridge.exe", dir, new[] { root });
        Assert(File.ReadAllText(path) == NativeHost.Json(@"C:\99p\99p-bridge.exe", new[] { "aaa" }), "manifest written");
        using var key = Registry.CurrentUser.OpenSubKey($@"{root}\{NativeHost.HostName}");
        Assert(key?.GetValue(null) as string == path, "registry points at the manifest");
    }
    finally
    {
        Registry.CurrentUser.DeleteSubKeyTree(@"Software\99passwords-tests", throwOnMissingSubKey: false);
        Directory.Delete(dir, recursive: true);
    }
}

/// Reads from one stream and writes to another (a child's stdout and stdin).
sealed class DuplexStream(Stream read, Stream write) : Stream
{
    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override int Read(byte[] buffer, int offset, int count) => read.Read(buffer, offset, count);
    public override void Write(byte[] buffer, int offset, int count) => write.Write(buffer, offset, count);
    public override void Flush() => write.Flush();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    protected override void Dispose(bool disposing) { read.Dispose(); write.Dispose(); }
}

sealed class FakeApp : IBridgeDelegate
{
    public string? LastHost;
    public string? Cancelled;
    public string AppVersion => "test";
    public bool IsLocked => false;
    public void OpenPanel(Action<bool> reply) => reply(true);

    public void Fill(FillRequest request, Action<FillReply> reply)
    {
        reply(new FillReply.Preview("s3cret"));
        reply(new FillReply.Fill("new@example.com", "s3cret", null));
    }

    public void Cancel(string reqId) => Cancelled = reqId;

    public void HasMatch(BrowserSite site, Action<List<LoginSummary>, List<LoginSummary>, bool> reply)
    {
        LastHost = site.Host;
        reply(new() { new("7", "GitHub", "octocat") }, new(), false);
    }

    public string? GeneratePassword() => "generated";
}
