// Named pipe server for `99p-bridge` (SPEC §12.1, Windows): the twin of
// macos/BridgeServer/BridgeServer.swift. The pipe's ACL admits only the
// current user, and every client process must run as that user.

using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;

namespace NinetyNine.VaultKit.Bridge;

/// What the app implements. Calls arrive on background threads.
public interface IBridgeDelegate
{
    string AppVersion { get; }
    bool IsLocked { get; }
    void OpenPanel(Action<bool> reply);
    /// Show the panel for `request` and call `reply` (Preview any number of
    /// times, then one final reply). For signup, save to the card before
    /// replying with Fill.
    void Fill(FillRequest request, Action<FillReply> reply);
    /// The extension gave up on a request (timeout or tab closed).
    void Cancel(string reqId);
    /// The logins for `host` and all identities (names only). None while locked.
    void HasMatch(BrowserSite site, Action<List<LoginSummary>, List<LoginSummary>, bool> reply);
    /// A new password from the app's generator settings (works while locked).
    string? GeneratePassword();
}

public sealed class BridgeServer
{
    /// Pipe names are machine-wide; the bridge builds the same name.
    public static string DefaultPipeName => $"99passwords-bridge-{Environment.UserName}";

    public string PipeName { get; }
    /// If not empty, only these extension ids may talk to the app.
    public HashSet<string> AllowedExtensionIds { get; set; } = new();
    public IBridgeDelegate? Delegate { get; set; }
    readonly CancellationTokenSource stop = new();

    public BridgeServer(string? pipeName = null) => PipeName = pipeName ?? DefaultPipeName;

    /// Starts listening. Throws if another process already owns the pipe name.
    public void Start()
    {
        var first = Create(first: true); // fails if someone else holds the name
        _ = AcceptLoop(first);
    }

    public void Stop() => stop.Cancel();

    NamedPipeServerStream Create(bool first)
    {
        var opts = PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly;
        if (first) opts |= PipeOptions.FirstPipeInstance;
        return new NamedPipeServerStream(PipeName, PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, opts);
    }

    async Task AcceptLoop(NamedPipeServerStream pipe)
    {
        while (!stop.IsCancellationRequested)
        {
            try { await pipe.WaitForConnectionAsync(stop.Token); }
            catch { pipe.Dispose(); return; }
            var conn = pipe;
            try { pipe = Create(first: false); }
            catch { conn.Dispose(); return; }
            if (!ClientIsSameUser(conn))
            {
                conn.Dispose();
                continue;
            }
            var c = new BridgeConnection(conn);
            _ = Task.Run(() => Serve(c));
        }
        pipe.Dispose();
    }

    void Serve(BridgeConnection conn)
    {
        using var _ = conn;
        while (conn.Receive() is { } msg)
        {
            if (Msg.Int(msg, "v") != 1 || Msg.Str(msg, "type") is not { } type) return;
            var d = Delegate;
            switch (type)
            {
                case "bridge_hello":
                    conn.CallerOrigin = Msg.Str(msg, "caller_origin");
                    if (AllowedExtensionIds.Count > 0)
                    {
                        var id = conn.CallerOrigin?.Replace("chrome-extension://", "").Trim('/');
                        if (id == null || !AllowedExtensionIds.Contains(id)) return;
                    }
                    break;
                case "hello":
                    conn.Send(new JsonObject
                    {
                        ["v"] = 1, ["type"] = "hello",
                        ["app_version"] = d?.AppVersion ?? "0",
                        ["locked"] = d?.IsLocked ?? true,
                    });
                    break;
                case "open":
                    var openId = Msg.Str(msg, "req_id") ?? "";
                    if (openId.Length == 0 || openId.Length > 64)
                    {
                        conn.Send(new JsonObject { ["v"] = 1, ["type"] = "error", ["code"] = "bad_request", ["req_id"] = openId });
                        continue;
                    }
                    void OpenReply(bool shown) => conn.Send(shown
                        ? new JsonObject { ["v"] = 1, ["type"] = "opened", ["req_id"] = openId }
                        : new JsonObject { ["v"] = 1, ["type"] = "error", ["code"] = "unavailable", ["req_id"] = openId });
                    if (d == null) OpenReply(false);
                    else d.OpenPanel(OpenReply);
                    break;
                case "fill_request":
                    var req = FillRequest.Parse(msg);
                    if (req == null)
                    {
                        conn.Send(new JsonObject { ["v"] = 1, ["type"] = "error", ["code"] = "bad_request", ["req_id"] = Msg.Str(msg, "req_id") ?? "" });
                        continue;
                    }
                    if (d == null)
                    {
                        conn.Send(new FillReply.Error("unavailable").Message(req));
                        continue;
                    }
                    d.Fill(req, reply => conn.Send(reply.Message(req)));
                    break;
                case "has_match":
                    var reqId = Msg.Str(msg, "req_id") ?? "";
                    if (d == null || BrowserSite.FromMessage(msg, legacyHost: true) is not { } site)
                    {
                        conn.Send(HasMatch(reqId, null, new(), new(), true));
                        continue;
                    }
                    d.HasMatch(site, (logins, ids, locked) => conn.Send(HasMatch(reqId, site.Origin, logins, ids, locked)));
                    break;
                case "generate":
                    var gid = Msg.Str(msg, "req_id") ?? "";
                    if (d?.GeneratePassword() is { } pw)
                        conn.Send(new JsonObject { ["v"] = 1, ["type"] = "generate", ["req_id"] = gid, ["password"] = pw });
                    else
                        conn.Send(new JsonObject { ["v"] = 1, ["type"] = "error", ["code"] = "unavailable", ["req_id"] = gid });
                    break;
                case "cancel":
                    if (Msg.Str(msg, "req_id") is { } cid) d?.Cancel(cid);
                    break;
                default:
                    conn.Send(new JsonObject { ["v"] = 1, ["type"] = "error", ["code"] = "unknown_type" });
                    break;
            }
        }
    }

    static JsonObject HasMatch(string reqId, string? origin, List<LoginSummary> logins, List<LoginSummary> identities, bool locked)
    {
        var list = locked ? new() : logins.Take(20).ToList();
        var ids = locked ? new() : identities.Take(20).ToList();
        return new JsonObject
        {
            ["v"] = 1, ["type"] = "has_match", ["req_id"] = reqId, ["origin"] = origin, ["match"] = list.Count > 0, ["locked"] = locked,
            ["logins"] = new JsonArray(list.Select(l => (JsonNode)l.Message()).ToArray()),
            ["identities"] = new JsonArray(ids.Select(l => (JsonNode)new JsonObject { ["id"] = l.Id, ["name"] = l.Name }).ToArray()),
        };
    }

    // MARK: peer check

    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    const uint TOKEN_QUERY = 0x0008;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    /// The client process must run as the same user as the app.
    static bool ClientIsSameUser(NamedPipeServerStream pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid)) return false;
        var process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (process == IntPtr.Zero) return false;
        try
        {
            if (!OpenProcessToken(process, TOKEN_QUERY, out var token)) return false;
            try
            {
                using var them = new WindowsIdentity(token);
                using var me = WindowsIdentity.GetCurrent();
                return them.User != null && them.User == me.User;
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(process); }
    }
}

/// One bridge connection (one Chrome native messaging port).
public sealed class BridgeConnection : IDisposable
{
    public const int MaxMessage = 64 * 1024;
    readonly Stream stream;
    readonly object writeLock = new();
    bool closed;
    public string? CallerOrigin { get; internal set; }

    public BridgeConnection(Stream s) => stream = s;

    public JsonObject? Receive()
    {
        var header = new byte[4];
        if (!ReadExact(header)) return null;
        var n = BitConverter.ToInt32(header, 0); // little-endian on every Windows target
        if (n <= 0 || n > MaxMessage) return null;
        var body = new byte[n];
        try
        {
            if (!ReadExact(body)) return null;
            return JsonNode.Parse(Encoding.UTF8.GetString(body)) as JsonObject;
        }
        catch (JsonException) { return null; }
        finally { Array.Clear(body); }
    }

    public void Send(JsonObject message)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(message);
        try
        {
            if (body.Length > MaxMessage) return;
            var frame = new byte[4 + body.Length];
            BitConverter.GetBytes(body.Length).CopyTo(frame, 0);
            body.CopyTo(frame, 4);
            lock (writeLock)
            {
                if (closed) return;
                try { stream.Write(frame); stream.Flush(); } catch (IOException) { } catch (ObjectDisposedException) { }
            }
            Array.Clear(frame);
        }
        finally { Array.Clear(body); }
    }

    bool ReadExact(byte[] buf)
    {
        var off = 0;
        try
        {
            while (off < buf.Length)
            {
                var r = stream.Read(buf, off, buf.Length - off);
                if (r <= 0) return false;
                off += r;
            }
            return true;
        }
        catch (IOException) { return false; }
        catch (ObjectDisposedException) { return false; }
    }

    public void Dispose()
    {
        lock (writeLock)
        {
            closed = true;
            stream.Dispose();
        }
    }
}
