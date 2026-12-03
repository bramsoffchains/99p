// Entry point: one instance per user, a tray icon, the panel and the browser
// bridge. Twin of macos/.../App.swift and Bridge.swift.

using System.IO;
using System.Windows;
using System.Windows.Threading;
using NinetyNine.VaultKit;
using NinetyNine.VaultKit.Bridge;
using Forms = System.Windows.Forms;

namespace NinetyNine.App;

public sealed class App : Application
{
    /// The Chrome extension's id, pinned by the `key` in extension/manifest.json.
    public const string BuiltInExtensionId = "bjppeeoihhidakjbpmbpmhcddcebiieg";

    AppModel model = null!;
    PanelWindow panel = null!;
    Forms.NotifyIcon tray = null!;
    readonly BridgeHandler bridge = new();
    static Mutex? single;
    static string Instance = "";

    [STAThread]
    public static int Main(string[] args)
    {
        // One instance per user session; a second launch opens the panel of the first.
        var instance = $"99passwords-{Environment.UserName}";
#if DEBUG
        // Screenshots run beside a real instance.
        if (Environment.GetEnvironmentVariable("P99_SNAPSHOT") is { Length: > 0 }) instance += "-snapshot";
#endif
        Instance = instance;
        single = new Mutex(true, $@"Local\{instance}", out var first);
        if (!first)
        {
            using var wake = EventWaitHandle.OpenExisting($@"Local\{instance}-show");
            if (!args.Contains("--background")) wake.Set();
            return 0;
        }
        var app = new App { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.Startup += (_, _) => app.Launch(args);
        return app.Run();
    }

    void Launch(string[] args)
    {
        model = new AppModel();
        panel = new PanelWindow(model);
        model.ShowPanel = panel.Present;
        model.HidePanel = panel.HidePanel;
        model.LockedChanged = bridge.SetLocked;
        panel.Hidden += () => model.CancelFill(null, notify: true);

        var icon = GetResourceStream(new Uri("pack://application:,,,/app.ico")).Stream;
        tray = new Forms.NotifyIcon { Icon = new System.Drawing.Icon(icon, Forms.SystemInformation.SmallIconSize), Text = "99passwords", Visible = true };
        tray.MouseUp += (_, e) => { if (e.Button == Forms.MouseButtons.Left) panel.Toggle(); };
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Open 99passwords", null, (_, _) => panel.Present());
        menu.Items.Add("Lock", null, (_, _) => model.Lock());
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Quit", null, (_, _) => Quit());
        tray.ContextMenuStrip = menu;

        // A second launch (Start menu, the bridge) asks us to show the panel.
        var wake = new EventWaitHandle(false, EventResetMode.AutoReset, $@"Local\{Instance}-show");
        new Thread(() => { while (wake.WaitOne()) Dispatcher.BeginInvoke(panel.Present); }) { IsBackground = true }.Start();

        // UI testing only: in-memory YubiKeys (debug builds, P99_MOCK=1; never in a release).
#if DEBUG
        if (Environment.GetEnvironmentVariable("P99_MOCK") == "1") Vault.EnableMock(2, demo: true, touchMs: 800);
#endif
        bridge.Model = model;
        model.Start();
        bridge.Start();
        if (!args.Contains("--background")) panel.Present();
#if DEBUG
        if (Environment.GetEnvironmentVariable("P99_SNAPSHOT") is { Length: > 0 } dir) DevSnapshot.Run(model, panel, dir);
#endif
    }

    void Quit()
    {
        model.Lock();
        tray.Visible = false;
        tray.Dispose();
        Shutdown();
    }
}

/// Receives browser requests on bridge threads and hands them to the model.
sealed class BridgeHandler : IBridgeDelegate
{
    public AppModel? Model;
    volatile bool locked = true;
    readonly BridgeServer server = new();
    static Dispatcher Main => Application.Current.Dispatcher;

    public string AppVersion => typeof(App).Assembly.GetName().Version?.ToString(3) ?? "0.1.4";
    public bool IsLocked => locked;
    public void SetLocked(bool v) => locked = v;

    public void Start()
    {
        var ids = new[] { App.BuiltInExtensionId }.Concat(Prefs.Current.ExtensionIds).ToArray();
        server.AllowedExtensionIds = ids.ToHashSet();
        server.Delegate = this;
        try
        {
            server.Start();
            // Only point the browsers at the bridge when it is installed next to us.
            if (File.Exists(NativeHost.BundledBridgePath)) NativeHost.Install(ids);
        }
        catch (Exception e)
        {
            System.Diagnostics.Debug.WriteLine($"99passwords: browser bridge not started: {e.Message}");
        }
    }

    public void OpenPanel(Action<bool> reply) => Main.BeginInvoke(() =>
    {
        if (Model is not { } m) { reply(false); return; }
        m.ShowPanel();
        reply(true);
    });

    public void Fill(FillRequest request, Action<FillReply> reply) => Main.BeginInvoke(() =>
    {
        if (Model == null) reply(new FillReply.Error("unavailable"));
        else Model.BeginFill(request, reply);
    });

    public void HasMatch(BrowserSite site, Action<List<LoginSummary>, List<LoginSummary>, bool> reply) => Main.BeginInvoke(async () =>
    {
        if (Model is not { Screen: Screen.Unlocked } m)
        {
            reply(new(), new(), true);
            return;
        }
        var logins = (await m.MatchingLogins(site)).Select(e => new LoginSummary(e.Id, e.Name, e.Username)).ToList();
        List<LoginSummary> ids = site.HasExplicitPort ? new() :
            (await m.Identities()).Select(e => new LoginSummary(e.Id, e.Name, null)).ToList();
        reply(logins, ids, false);
    });

    public string? GeneratePassword() => PasswordGenerator.Make();

    public void Cancel(string reqId) => Main.BeginInvoke(() => Model?.CancelFill(reqId, notify: false));
}
