// The panel's screens. Each view builds its controls once; Update() refreshes
// the parts that follow the model (lists, buttons, counters).

using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using NinetyNine.VaultKit;
using NinetyNine.VaultKit.Bridge;
using static NinetyNine.App.Ui;

namespace NinetyNine.App;

public abstract class View
{
    protected readonly AppModel Model;
    public UIElement Root { get; protected set; } = new Grid();
    /// The control to focus when the view appears.
    public IInputElement? Focus { get; protected set; }
    protected View(AppModel m) => Model = m;
    public virtual void Update() { }
    public virtual void Closed() { }
}

// MARK: no card, setup, unlock

public sealed class NoCardView : View
{
    public NoCardView(AppModel m) : base(m)
    {
        var s = Stack(10,
            LogoImage(64),
            Text("Insert your YubiKey", 18, bold: true),
            Text("Your vault lives only on the key.\nPlug it in to unlock your passwords.", color: Muted),
            Small("Waiting for a key…"));
        foreach (FrameworkElement c in s.Children) c.HorizontalAlignment = HorizontalAlignment.Center;
        foreach (var t in s.Children.OfType<TextBlock>()) t.TextAlignment = TextAlignment.Center;
        s.VerticalAlignment = VerticalAlignment.Center;
        Root = s;
    }
}

public sealed class SetupView : View
{
    readonly Button create;
    readonly PasswordBox pass = Secret(), confirm = Secret();
    readonly TextBlock mismatch = Small("The two master passwords don't match.", Danger);
    readonly TextBlock strength = Small("");
    bool started;
    readonly Grid host = new();

    public SetupView(AppModel m, CardInfo card) : base(m)
    {
        var name = Field("My YubiKey");
        create = Button("Create vault", () => Model.Provision(card, pass.Password, name.Text.Trim()), full: true);
        pass.PasswordChanged += (_, _) => Update();
        confirm.PasswordChanged += (_, _) => Update();
        confirm.KeyDown += (_, e) => { if (e.Key == Key.Enter && create.IsEnabled) Model.Provision(card, pass.Password, name.Text.Trim()); };

        var intro = Bottom(
            Stack(16,
                LogoImage(48),
                Text("Welcome to 99passwords", 20, bold: true),
                Text("I got 99passwords, but a breach ain't one.", 12, color: Muted),
                Point("Your vault lives on your YubiKey", "Passwords are encrypted and stored on the key. No cloud, and nothing readable on this PC."),
                Point("Master password plus a touch", "Unlocking takes your master password and a tap on the key. One without the other gets nothing."),
                Point("Unplug to lock", "Pull the key out and the vault locks straight away."),
                Point("Still your YubiKey", "Passkeys, one-time codes and everything else on the key keep working as before. 99passwords only uses its smart-card (PIV) area.")),
            Button("Set up this YubiKey", () => { started = true; Show(); Focus = pass; pass.Focus(); }, full: true));

        var form = Bottom(
            Stack(14,
                Row(12, LogoImage(44), Stack(2, Text("Create your vault", 17, bold: true), Small($"On YubiKey {card.Serial}"))),
                Text("There is no way to recover the master password. After 255 wrong tries the YubiKey blocks itself for good and the vault on it is gone. You can clone it to a backup key later.", 12.5, color: Muted),
                Labelled("name", name),
                Labelled("master password", Stack(6, pass, strength)),
                Labelled("repeat master password", confirm),
                mismatch),
            create);
        intro.Tag = "intro";
        form.Tag = "form";
        host.Children.Add(intro);
        host.Children.Add(form);
        Root = host;
        Show();
        Update();
    }

    void Show()
    {
        foreach (FrameworkElement c in host.Children) c.Visibility = (string)c.Tag == (started ? "form" : "intro") ? Visibility.Visible : Visibility.Collapsed;
    }

    static StackPanel Point(string title, string text) => Stack(3, Text(title, 13, bold: true), Text(text, 12, color: Muted));

    public override void Update()
    {
        var p = pass.Password;
        create.IsEnabled = p.Length > 0 && p == confirm.Password && !Model.Busy;
        mismatch.Visibility = confirm.Password.Length > 0 && p != confirm.Password ? Visibility.Visible : Visibility.Collapsed;
        var s = Strength.Of(p);
        strength.Text = p.Length == 0 ? "" : s.Label;
        strength.Foreground = s.Color;
    }

    /// Scrolling content above a fixed button bar.
    public static Grid Bottom(UIElement content, UIElement bar)
    {
        var g = new Grid();
        g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var sc = Scroll(new Border { Child = content, Padding = new Thickness(24, 20, 24, 20) });
        var b = new Border { Child = bar, Padding = new Thickness(16), BorderBrush = Line, BorderThickness = new Thickness(0, 1, 0, 0) };
        Grid.SetRow(b, 1);
        g.Children.Add(sc);
        g.Children.Add(b);
        return g;
    }
}

/// A rough strength estimate for a master passphrase. It only informs.
public readonly record struct Strength(int Level, string Label, Brush Color)
{
    static readonly HashSet<string> Common = new()
    {
        "password", "passw0rd", "123456", "12345678", "123456789", "qwerty", "azerty", "letmein", "iloveyou",
        "admin", "welcome", "monkey", "dragon", "abc123", "111111", "000000", "password1", "yubikey",
    };

    public static Strength Of(string p)
    {
        var words = p.Split(new[] { ' ', '-', '_', '.', ',' }, StringSplitOptions.RemoveEmptyEntries).Count(w => w.Length >= 3);
        var pool = 0;
        if (p.Any(char.IsLower)) pool += 26;
        if (p.Any(char.IsUpper)) pool += 26;
        if (p.Any(char.IsDigit)) pool += 10;
        if (p.Any(c => !char.IsLetterOrDigit(c))) pool += 32;
        // Characters are rarely random, so count them at half their worth; a
        // run of words counts about 11 bits each (a big dictionary).
        var charBits = pool == 0 ? 0 : p.Length * Math.Log2(pool) * 0.5;
        var wordBits = words >= 3 ? words * 11.0 : 0;
        var b = (int)Math.Max(charBits, wordBits);
        if (Common.Contains(p.ToLowerInvariant()) || p.Distinct().Count() <= 2) b = Math.Min(b, 10);
        return b >= 64 ? new(3, "Strong", Ui.Ok) : b >= 40 ? new(2, "Fair", Warn) : new(1, "Weak", Danger);
    }
}

public sealed class UnlockView : View
{
    readonly PasswordBox pass = Secret();
    readonly Button go;
    readonly TextBlock tries = Small("");
    readonly StackPanel field, blocked;

    public UnlockView(AppModel m) : base(m)
    {
        go = Button("Unlock", Submit);
        pass.KeyDown += (_, e) => { if (e.Key == Key.Enter) Submit(); };
        pass.PasswordChanged += (_, _) => go.IsEnabled = pass.Password.Length > 0 && !Model.Busy;
        pass.Width = 230;
        field = Stack(8, Row(8, pass, go), tries);
        blocked = Stack(6,
            Text("This YubiKey is blocked", 13, bold: true, color: Danger),
            Text("The master password was wrong 255 times, so the key locked itself for good and the vault on it can't be opened. Use a backup key, or reset this one and set it up again.", 12, color: Muted));
        var s = Stack(14, LogoImage(76), Text("I got 99passwords, but a breach ain't one.", 12, color: Muted), field, blocked);
        foreach (FrameworkElement c in s.Children) c.HorizontalAlignment = HorizontalAlignment.Center;
        s.Margin = new Thickness(28, 70, 28, 0);
        Root = s;
        Focus = pass;
        Update();
    }

    void Submit()
    {
        if (pass.Password.Length == 0 || Model.Busy) return;
        Model.Unlock(pass.Password);
        pass.Clear();
    }

    public override void Update()
    {
        var isBlocked = Model.PinTriesLeft == 0;
        blocked.Visibility = isBlocked ? Visibility.Visible : Visibility.Collapsed;
        field.Visibility = isBlocked || Model.TouchPrompt ? Visibility.Collapsed : Visibility.Visible;
        go.IsEnabled = pass.Password.Length > 0 && !Model.Busy;
        pass.IsEnabled = !Model.Busy;
        // Only after 10 wrong passphrases, so a typo or two stays quiet.
        if (Model.PinTriesLeft is { } n && n <= AppModel.ShowTriesBelow)
        {
            tries.Text = $"{n} wrong master password{(n == 1 ? "" : "s")} left before this YubiKey blocks";
            tries.Foreground = n <= 10 ? Warn : Muted;
        }
        else tries.Text = "";
    }
}

// MARK: list

public sealed class ListView : View
{
    readonly TextBox search = Field(hint: "Search");
    readonly StackPanel items = new();
    readonly Border fillBanner = new() { Background = Faint, Padding = new Thickness(14, 10, 14, 10) };
    readonly TextBlock footer = Small("");

    public ListView(AppModel m) : base(m)
    {
        search.TextChanged += (_, _) => Update();
        search.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter && Visible().FirstOrDefault() is { } first) Pick(first);
        };
        var add = Icon("", "New item", () => { });
        add.Click += (_, _) => AddMenu(add);
        var header = new DockPanel { Margin = new Thickness(10, 10, 6, 8) };
        var tools = Row(0, add, Icon("", "Settings", () => Model.Go(new Route.Settings())), Icon("", "Lock", Model.Lock));
        DockPanel.SetDock(tools, Dock.Right);
        header.Children.Add(tools);
        header.Children.Add(search);

        var g = new Grid();
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetRow(fillBanner, 1);
        var sc = Scroll(items);
        Grid.SetRow(sc, 2);
        var foot = new Border { Child = footer, Padding = new Thickness(14, 6, 14, 6), BorderBrush = Line, BorderThickness = new Thickness(0, 1, 0, 0) };
        Grid.SetRow(foot, 3);
        g.Children.Add(header);
        g.Children.Add(fillBanner);
        g.Children.Add(sc);
        g.Children.Add(foot);
        Root = g;
        Focus = search;
        Update();
    }

    void AddMenu(Button anchor)
    {
        var menu = new ContextMenu { PlacementTarget = anchor, Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom };
        foreach (var (title, kind) in new[] { ("Login", EntryKind.Login), ("Card", EntryKind.Card), ("Secure note", EntryKind.Note), ("Identity", EntryKind.Identity) })
        {
            var item = new MenuItem { Header = title };
            item.Click += (_, _) => Model.Go(new Route.Edit(null, kind));
            menu.Items.Add(item);
        }
        menu.IsOpen = true;
    }

    List<EntryInfo> Visible()
    {
        // While filling, show the site's matches first (all of them if nothing is typed).
        if (Model.Fill != null && search.Text.Trim().Length == 0) return Model.FillMatches;
        return Model.Filtered(search.Text);
    }

    void Pick(EntryInfo e)
    {
        if (Model.Fill != null) Model.CompleteFill(e);
        else Model.Go(new Route.Detail(e.Id));
    }

    public override void Update()
    {
        if (Model.Fill is { } f)
        {
            var what = f.Mode switch
            {
                FillRequest.Kind.Totp => "a one-time code",
                FillRequest.Kind.Identity => "an identity",
                _ => "a login",
            };
            var cancel = Button("Cancel", () => Model.CancelFill(null, notify: true), prominent: false);
            var dock = new DockPanel();
            DockPanel.SetDock(cancel, Dock.Right);
            dock.Children.Add(cancel);
            dock.Children.Add(Stack(2, Text($"Fill into {f.Host}?", 13, bold: true), Small($"Pick {what}. Enter fills the first one.")));
            fillBanner.Child = dock;
            fillBanner.Visibility = Visibility.Visible;
        }
        else fillBanner.Visibility = Visibility.Collapsed;

        items.Children.Clear();
        var list = Visible();
        if (list.Count == 0)
        {
            var msg = Model.Fill != null && search.Text.Trim().Length == 0
                ? (Model.Fill.Mode == FillRequest.Kind.Identity ? "No identities yet. Search, or add one with +." : $"No login for {Model.Fill.Host}. Search, or add one with +.")
                : Model.Entries.Count == 0 ? "No items yet. Add one with +." : "Nothing matches.";
            var t = Small(msg);
            t.Margin = new Thickness(16);
            items.Children.Add(t);
        }
        foreach (var e in list) items.Children.Add(Item(e));
        footer.Text = Model.Capacity is { } c
            ? $"{Model.Entries.Count} item{(Model.Entries.Count == 1 ? "" : "s")} · {c.Used * 100 / Math.Max(1, c.Total)}% of the YubiKey used"
            : "";
    }

    Button Item(EntryInfo e)
    {
        var sub = e.Username ?? e.Hosts.FirstOrDefault() ?? EntryKind.Name(e.Kind);
        var row = new DockPanel();
        var tile = Tile(new(e.Name, e.Hosts.FirstOrDefault()), Model);
        DockPanel.SetDock(tile, Dock.Left);
        row.Children.Add(tile);
        if (e.Kind == EntryKind.Login)
        {
            var copy = Icon("", "Copy password", () => { var i = e.Fields.FindIndex(f => f.Kind == FieldKind.Password); if (i >= 0) Model.Copy(e, i); });
            DockPanel.SetDock(copy, Dock.Right);
            row.Children.Add(copy);
        }
        var text = Stack(1, Text(e.Name, 13.5, bold: true, wrap: false), Small(sub));
        text.Margin = new Thickness(10, 0, 0, 0);
        text.VerticalAlignment = VerticalAlignment.Center;
        row.Children.Add(text);
        var b = new Button
        {
            Content = row,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Padding = new Thickness(12, 7, 8, 7),
            Cursor = Cursors.Hand,
        };
        b.Click += (_, _) => Pick(e);
        return b;
    }
}

// MARK: detail

public sealed class DetailView : View
{
    readonly EntryInfo entry;
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    TextBlock? totpText;

    public DetailView(AppModel m, EntryInfo e) : base(m)
    {
        entry = e;
        var header = Header("", () => Model.Go(new Route.List()),
            Icon("", "Edit", () => Model.Go(new Route.Edit(e.Id, e.Kind))),
            Icon("", "Delete", ConfirmDelete));
        var rows = new List<UIElement>();
        for (var i = 0; i < e.Fields.Count; i++) rows.Add(FieldRow(e.Fields[i], i));
        var body = new StackPanel { Margin = new Thickness(16, 4, 16, 16) };
        body.Children.Add(Row(12, Tile(new(e.Name, e.Hosts.FirstOrDefault()), Model, 48),
            Stack(2, Text(e.Name, 18, bold: true), Small(EntryKind.Name(e.Kind)))));
        if (rows.Count > 0)
        {
            var c = Card(rows.ToArray());
            c.Margin = new Thickness(0, 14, 0, 0);
            body.Children.Add(c);
        }
        if (e.Hosts.Count > 0)
        {
            var c = Card(e.Hosts.Select(h => (UIElement)Pad(Labelled("website", Text(h, 14)))).ToArray());
            c.Margin = new Thickness(0, 12, 0, 0);
            body.Children.Add(c);
        }
        if (e.UpdatedAt > 0)
        {
            var t = Small($"Last edited {DateTimeOffset.FromUnixTimeSeconds(e.UpdatedAt).LocalDateTime:g}");
            t.Margin = new Thickness(2, 12, 0, 0);
            body.Children.Add(t);
        }
        var d = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        d.Children.Add(header);
        d.Children.Add(Scroll(body));
        Root = d;
        if (e.HasTotp)
        {
            timer.Tick += async (_, _) => await RefreshTotp();
            timer.Start();
            _ = RefreshTotp();
        }
    }

    public override void Closed() => timer.Stop();

    async Task RefreshTotp()
    {
        if (totpText == null) return;
        if (await Model.Totp(entry) is { } t) totpText.Text = $"{t.Code[..(t.Code.Length / 2)]} {t.Code[(t.Code.Length / 2)..]}   ·  {t.SecondsLeft}s";
    }

    UIElement FieldRow(FieldInfo f, int index)
    {
        var label = f.Label ?? FieldKind.Name(f.Kind);
        var value = Text(f.Secret ? "••••••••" : f.Value ?? "", 14, wrap: true);
        if (f.Kind == FieldKind.Totp)
        {
            totpText = value;
            value.FontFamily = Mono;
            value.Text = "…";
        }
        var tools = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        if (f.Kind == FieldKind.Totp)
            tools.Children.Add(Icon("", "Copy code", () => Model.CopyTotp(entry)));
        else
        {
            if (f.Secret)
            {
                var shown = false;
                tools.Children.Add(Icon("", "Show", async () =>
                {
                    shown = !shown;
                    value.Text = shown ? await Model.Reveal(entry, index) ?? "" : "••••••••";
                    value.FontFamily = shown ? Mono : new FontFamily("Segoe UI");
                }));
            }
            tools.Children.Add(Icon("", "Copy", () =>
            {
                if (f.Secret) Model.Copy(entry, index);
                else Model.CopyPlain(f.Value ?? "", label);
            }));
        }
        var d = new DockPanel();
        DockPanel.SetDock(tools, Dock.Right);
        d.Children.Add(tools);
        d.Children.Add(Labelled(label, value));
        return Pad(d);
    }

    void ConfirmDelete()
    {
        var ok = PanelWindow.Modal(() => MessageBox.Show(PanelWindow.Current!, $"Delete \"{entry.Name}\" from the YubiKey?", "99passwords", MessageBoxButton.OKCancel, MessageBoxImage.Warning));
        if (ok == MessageBoxResult.OK) Model.Delete(entry);
    }
}
