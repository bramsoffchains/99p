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
    readonly ComboBox storageMode = StorageModePicker();
    readonly TextBox attempts = Field(byte.MaxValue.ToString());
    readonly Button introReset, setupReset;
    bool started;
    readonly Grid host = new();

    public SetupView(AppModel m, CardInfo card) : base(m)
    {
        var name = Field("My YubiKey");
        void Provision()
        {
            if (ParsePasswordAttemptLimit(attempts) is { } limit)
                Model.Provision(card, pass.Password, name.Text.Trim(), storageMode.SelectedIndex == 1, limit);
        }
        create = Button("Create vault", Provision, full: true);
        introReset = Button("Reset YubiKey PIV…", () => PivResetDialog.Open(Model, card), prominent: false);
        setupReset = Button("Reset YubiKey PIV…", () => PivResetDialog.Open(Model, card), prominent: false);
        pass.PasswordChanged += (_, _) => Update();
        confirm.PasswordChanged += (_, _) => Update();
        attempts.TextChanged += (_, _) => Update();
        confirm.KeyDown += (_, e) => { if (e.Key == Key.Enter && create.IsEnabled) Provision(); };
        var storageDetail = Small(StorageModeDetail(false));
        storageMode.SelectionChanged += (_, _) => storageDetail.Text = StorageModeDetail(storageMode.SelectedIndex == 1);

        var intro = Bottom(
            Stack(16,
                LogoImage(48),
                Text("Welcome to 99passwords", 20, bold: true),
                Text("I got 99passwords, but a breach ain't one.", 12, color: Muted),
                Point("Your vault lives on your YubiKey", "Passwords are encrypted and stored on the key. No cloud, and nothing readable on this PC."),
                Point("Master password plus a touch", "Unlocking takes your master password and a tap on the key. One without the other gets nothing."),
                Point("Unplug to lock", "Pull the key out and the vault locks straight away."),
                Point("Still your YubiKey", "Passkeys, one-time codes and everything else on the key keep working as before. 99passwords only uses its smart-card (PIV) area.")),
            Stack(8, Button("Set up this YubiKey", () => { started = true; Show(); Focus = pass; pass.Focus(); }, full: true), introReset));

        var form = Bottom(
            Stack(14,
                Row(12, LogoImage(44), Stack(2, Text("Create your vault", 17, bold: true), Small($"On YubiKey {card.Serial}"))),
                Text("Keep your master password safe. You can clone this vault to a backup YubiKey after setup.", 12.5, color: Muted),
                Labelled("name", name),
                Labelled("master password", Stack(6, pass, strength)),
                Labelled("repeat master password", confirm),
                mismatch,
                PasswordAttemptLimitField(attempts),
                Labelled("storage mode", Stack(6, storageMode, storageDetail)), setupReset),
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
        create.IsEnabled = p.Length > 0 && p == confirm.Password && ParsePasswordAttemptLimit(attempts) != null && !Model.Busy;
        attempts.IsEnabled = storageMode.IsEnabled = !Model.Busy;
        introReset.IsEnabled = setupReset.IsEnabled = !Model.Busy;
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

/// Like the macOS lock screen (after 1Password's): a grey band with the logo
/// on its edge, the tagline, and one password field with reveal and submit
/// inside it. While the YubiKey waits for a touch, the field turns into the
/// gold prompt.
public sealed class UnlockView : View
{
    public const double Band = 110;
    readonly PasswordBox pass = new();
    readonly TextBox shown = new();
    readonly Button reveal, go;
    readonly Button reset;
    readonly Border field, ring, touch;
    readonly ProgressBar spinner = new() { IsIndeterminate = true, Width = 18, Height = 3, Foreground = Ui.Label, Background = Brushes.Transparent, BorderThickness = new Thickness(0) };
    readonly TextBlock tries = Small("");
    readonly StackPanel blocked;
    bool showing;

    public UnlockView(AppModel m) : base(m)
    {
        foreach (Control c in new Control[] { pass, shown })
        {
            c.BorderThickness = new Thickness(0);
            c.Background = Brushes.Transparent;
            c.FontSize = 14;
            c.VerticalContentAlignment = VerticalAlignment.Center;
            c.Padding = new Thickness(10, 0, 4, 0);
        }
        shown.Visibility = Visibility.Collapsed;
        pass.KeyDown += (_, e) => { if (e.Key == Key.Enter) Submit(); };
        shown.KeyDown += (_, e) => { if (e.Key == Key.Enter) Submit(); };
        pass.PasswordChanged += (_, _) => { if (!showing) shown.Text = pass.Password; Update(); };
        shown.TextChanged += (_, _) => { if (showing) pass.Password = shown.Text; Update(); };
        var input = new Grid();
        input.Children.Add(pass);
        input.Children.Add(shown);
        var hint = new TextBlock { Text = "Enter your master password", Foreground = Brushes.Gray, FontSize = 14, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
        input.Children.Insert(0, hint);
        pass.PasswordChanged += (_, _) => hint.Visibility = pass.Password.Length == 0 ? Visibility.Visible : Visibility.Hidden;

        reveal = Icon("", "Show password", () =>
        {
            showing = !showing;
            shown.Visibility = showing ? Visibility.Visible : Visibility.Collapsed;
            pass.Visibility = showing ? Visibility.Collapsed : Visibility.Visible;
            ((TextBlock)reveal!.Content).Text = showing ? "" : "";
            (showing ? (Control)shown : pass).Focus();
        }, 13);
        go = Icon("", "Unlock", Submit, 13);
        var tools = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        tools.Children.Add(spinner);
        tools.Children.Add(reveal);
        tools.Children.Add(new Border { Width = 1, Height = 20, Background = Line, Margin = new Thickness(2, 0, 2, 0) });
        tools.Children.Add(go);
        var row = new DockPanel();
        DockPanel.SetDock(tools, Dock.Right);
        row.Children.Add(tools);
        row.Children.Add(input);
        field = new Border
        {
            Child = row, Height = 36, CornerRadius = new CornerRadius(8), Background = Brushes.White,
            BorderBrush = Line, BorderThickness = new Thickness(1), Padding = new Thickness(0, 0, 2, 0),
        };
        // The soft focus ring of the macOS field, drawn just outside it.
        ring = new Border { Child = field, BorderThickness = new Thickness(2.5), CornerRadius = new CornerRadius(10.5), Margin = new Thickness(-2.5), BorderBrush = Brushes.Transparent };
        field.IsKeyboardFocusWithinChanged += (_, _) => ring.BorderBrush = field.IsKeyboardFocusWithin ? FocusRing : Brushes.Transparent;

        touch = TouchPrompt();
        blocked = Stack(6,
            Text("This YubiKey is blocked", 13, bold: true, color: Danger),
            Text("This YubiKey used all its password attempts and can no longer open its vault. Use a backup YubiKey or a backup file with its recovery key.", 12, color: Muted));
        reset = Button("Reset YubiKey PIV…", () =>
        {
            if (Model.CurrentCard is { } card) PivResetDialog.Open(Model, card);
        }, prominent: false);
        reset.HorizontalAlignment = HorizontalAlignment.Center;
        reset.Margin = new Thickness(0, 8, 0, 0);

        var tagline = Text("I got 99passwords, but a breach ain't one.", 12.5, color: Muted);
        tagline.FontStyle = FontStyles.Italic;
        tagline.HorizontalAlignment = HorizontalAlignment.Center;
        tagline.Margin = new Thickness(0, 0, 0, 14);
        tries.HorizontalAlignment = HorizontalAlignment.Center;
        tries.Margin = new Thickness(0, 10, 0, 0);
        var lower = new StackPanel { Margin = new Thickness(32, 62, 32, 0) };
        foreach (var e in new UIElement[] { tagline, ring, touch, blocked, tries, reset }) lower.Children.Add(e);

        // Grey band, its bottom hairline, then the logo sitting on that edge.
        var band = new Border { Height = Band, Background = BandGrey, BorderBrush = Line, BorderThickness = new Thickness(0, 0, 0, 1), VerticalAlignment = VerticalAlignment.Top };
        var logo = LogoImage(76);
        logo.VerticalAlignment = VerticalAlignment.Top;
        logo.HorizontalAlignment = HorizontalAlignment.Center;
        logo.Margin = new Thickness(0, Band - 38, 0, 0);
        logo.Effect = new System.Windows.Media.Effects.DropShadowEffect { BlurRadius = 6, ShadowDepth = 1, Opacity = 0.12, Direction = 270 };
        var lowerHost = new Border { Child = lower, Margin = new Thickness(0, Band, 0, 0) };
        var g = new Grid();
        g.Children.Add(band);
        g.Children.Add(lowerHost);
        g.Children.Add(logo);
        Root = g;
        Focus = pass;
        Update();
    }

    /// The gold "touch your YubiKey" prompt, as on macOS.
    public static Border TouchPrompt()
    {
        var dot = new Grid { Width = 22, Height = 22, VerticalAlignment = VerticalAlignment.Center };
        dot.Children.Add(new System.Windows.Shapes.Ellipse { Width = 20, Height = 20, Fill = GoldSoft });
        dot.Children.Add(new System.Windows.Shapes.Ellipse { Width = 10, Height = 10, Fill = Gold });
        var text = Stack(1, Text("Touch your YubiKey", 13, bold: true), Text("Tap the gold contact.", 11, color: Muted));
        text.VerticalAlignment = VerticalAlignment.Center;
        var row = Row(10, dot, text);
        row.VerticalAlignment = VerticalAlignment.Center;
        return new Border
        {
            Child = row, Height = 44, Padding = new Thickness(10, 0, 12, 0), CornerRadius = new CornerRadius(8),
            Background = GoldTint, BorderBrush = GoldEdge, BorderThickness = new Thickness(1),
        };
    }

    void Submit()
    {
        if (pass.Password.Length == 0 || Model.Busy) return;
        Model.Unlock(pass.Password);
        pass.Clear();
        shown.Clear();
    }

    public override void Update()
    {
        var isBlocked = Model.PasswordAttempts?.Remaining == 0;
        blocked.Visibility = isBlocked ? Visibility.Visible : Visibility.Collapsed;
        touch.Visibility = Model.TouchPrompt && !isBlocked ? Visibility.Visible : Visibility.Collapsed;
        reset.Visibility = Model.TouchPrompt || Model.CurrentCard == null ? Visibility.Collapsed : Visibility.Visible;
        reset.IsEnabled = !Model.Busy;
        ring.Visibility = isBlocked || Model.TouchPrompt ? Visibility.Collapsed : Visibility.Visible;
        spinner.Visibility = Model.Busy ? Visibility.Visible : Visibility.Collapsed;
        reveal.Visibility = go.Visibility = Model.Busy ? Visibility.Collapsed : Visibility.Visible;
        go.IsEnabled = pass.Password.Length > 0;
        ((TextBlock)go.Content).Foreground = pass.Password.Length > 0 ? Ui.Label : Brushes.LightGray;
        pass.IsEnabled = shown.IsEnabled = !Model.Busy;
        if (Model.PasswordAttempts is { Remaining: > 0 } attempts && !Model.TouchPrompt)
        {
            var n = attempts.Remaining;
            tries.Text = $"{(attempts.IsLowerBound ? "At least " : "")}{n} failed attempt{(n == 1 ? "" : "s")} left before this YubiKey blocks";
            tries.Foreground = n <= 10 ? Warn : Muted;
        }
        else tries.Text = "";
    }
}

public sealed class ResettingPivView : View
{
    public ResettingPivView(AppModel m) : base(m)
    {
        var content = Stack(10, Text("Resetting YubiKey PIV…", 17, bold: true),
            Small("Keep the YubiKey connected until the reset finishes."));
        content.HorizontalAlignment = HorizontalAlignment.Center;
        content.VerticalAlignment = VerticalAlignment.Center;
        Root = content;
    }
}

static class PivResetDialog
{
    public static void Open(AppModel model, CardInfo card)
    {
        if (model.Busy) return;
        var dialog = new Window
        {
            Title = "Reset YubiKey PIV", SizeToContent = SizeToContent.WidthAndHeight, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Owner = PanelWindow.Current, ShowInTaskbar = false,
        };
        var serial = Field(hint: $"Type serial {card.Serial} to confirm");
        var erase = Button("Erase PIV", () => dialog.DialogResult = true);
        erase.IsEnabled = false;
        serial.TextChanged += (_, _) => erase.IsEnabled = serial.Text == card.Serial.ToString();
        var cancel = Button("Cancel", () => dialog.DialogResult = false, prominent: false);
        cancel.IsCancel = true;
        dialog.Content = new Border
        {
            Width = 400, Padding = new Thickness(18),
            Child = Stack(10,
                Text($"This permanently erases the vault and other user PIV keys, certificates and data on YubiKey {card.Serial}. Verify any backups you need before continuing."),
                Small("PIV credentials return to factory defaults. Passkeys and other YubiKey 5 applications are unaffected."),
                serial, Row(8, cancel, erase)),
        };
        dialog.Loaded += (_, _) => serial.Focus();
        if (PanelWindow.Modal(dialog.ShowDialog) == true && serial.Text == card.Serial.ToString()) model.ResetPiv(card);
    }
}

// MARK: list

public sealed class ListView : View
{
    readonly TextBox search = new()
    {
        FontSize = 15, BorderThickness = new Thickness(0), Background = Brushes.Transparent,
        VerticalContentAlignment = VerticalAlignment.Center, Padding = new Thickness(4, 0, 0, 0),
    };
    readonly StackPanel items = new();
    readonly Border fillBanner = new() { Background = Faint, Padding = new Thickness(14, 10, 14, 10), BorderBrush = Line, BorderThickness = new Thickness(0, 0, 0, 1) };
    readonly TextBlock section = Text("ALL ITEMS", 11, bold: true, color: Muted);
    readonly TextBlock footer = Small("");

    public ListView(AppModel m) : base(m)
    {
        search.TextChanged += (_, _) => Update();
        search.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter && Visible().FirstOrDefault() is { } first) Pick(first);
        };
        var hint = new TextBlock { Text = "Search", FontSize = 15, Foreground = Brushes.Silver, Margin = new Thickness(6, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
        search.TextChanged += (_, _) => hint.Visibility = search.Text.Length == 0 ? Visibility.Visible : Visibility.Hidden;
        var searchBox = new Grid { VerticalAlignment = VerticalAlignment.Center };
        searchBox.Children.Add(hint);
        searchBox.Children.Add(search);
        var glass = new TextBlock { Text = "", FontFamily = Glyphs, FontSize = 15, Foreground = Muted, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(2, 0, 6, 0) };
        var add = Button("+  New", () => { }, prominent: true);
        add.Padding = new Thickness(14, 6, 14, 6);
        add.Click += (_, _) => AddMenu(add);
        var header = new DockPanel { Margin = new Thickness(16, 10, 12, 10) };
        DockPanel.SetDock(glass, Dock.Left);
        DockPanel.SetDock(add, Dock.Right);
        header.Children.Add(glass);
        header.Children.Add(add);
        header.Children.Add(searchBox);
        var top = new Border { Child = header, BorderBrush = Line, BorderThickness = new Thickness(0, 0, 0, 1) };

        section.Margin = new Thickness(18, 14, 0, 6);
        var body = new StackPanel();
        body.Children.Add(section);
        body.Children.Add(items);
        items.Margin = new Thickness(8, 0, 8, 8);

        var tools = Row(0, Icon("", "Settings", () => Model.Go(new Route.Settings())), Icon("", "Lock", Model.Lock));
        var foot = new DockPanel();
        DockPanel.SetDock(tools, Dock.Right);
        foot.Children.Add(tools);
        footer.VerticalAlignment = VerticalAlignment.Center;
        footer.TextWrapping = TextWrapping.NoWrap;
        footer.TextTrimming = TextTrimming.CharacterEllipsis;
        foot.Children.Add(footer);
        var footBar = new Border { Child = foot, Padding = new Thickness(16, 4, 8, 4), Background = BandGrey, BorderBrush = Line, BorderThickness = new Thickness(0, 1, 0, 0) };

        var g = new Grid();
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetRow(fillBanner, 1);
        var sc = Scroll(body);
        Grid.SetRow(sc, 2);
        Grid.SetRow(footBar, 3);
        g.Children.Add(top);
        g.Children.Add(fillBanner);
        g.Children.Add(sc);
        g.Children.Add(footBar);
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
        if (Model.Fill != null && search.Text.Trim().Length == 0) return Model.FillMatches;
        var found = Model.Filtered(search.Text);
        return Model.Fill == null ? found : found.Where(e => Model.FillMatches.Any(m => m.Id == e.Id)).ToList();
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
            dock.Children.Add(Stack(2, Text($"Fill into {f.Origin}?", 13, bold: true), Small($"Pick {what}. Enter fills the first one.")));
            fillBanner.Child = dock;
            fillBanner.Visibility = Visibility.Visible;
        }
        else fillBanner.Visibility = Visibility.Collapsed;

        var searching = search.Text.Trim().Length > 0;
        section.Text = Model.Fill != null && !searching ? $"SUGGESTED FOR {Model.Fill.Host.ToUpperInvariant()}" : searching ? "RESULTS" : "ALL ITEMS";
        items.Children.Clear();
        var list = Visible();
        if (list.Count == 0)
        {
            var msg = Model.Fill != null && !searching
                ? (Model.Fill.Mode == FillRequest.Kind.Identity ? "No identities yet. Search, or add one with New." : $"No login for {Model.Fill.Host}. Search, or add one with New.")
                : Model.Entries.Count == 0 ? "No items yet. Add one with New." : "Nothing matches.";
            var t = Small(msg);
            t.Margin = new Thickness(10, 4, 10, 4);
            items.Children.Add(t);
        }
        foreach (var e in list) items.Children.Add(Item(e));
        footer.Text = Model.Capacity is { } c
            ? $"Updated {DateTimeOffset.FromUnixTimeSeconds(c.UpdatedAt).LocalDateTime:d MMM yyyy 'at' HH:mm} · {Kb(c.Used)} of {Kb(c.Total)} KB"
            : "";
    }

    static string Kb(int bytes) => Math.Max(1, (int)Math.Round(bytes / 1024.0)).ToString();

    Button Item(EntryInfo e)
    {
        var sub = e.Username ?? e.Hosts.FirstOrDefault() ?? EntryKind.Name(e.Kind);
        var row = new DockPanel();
        var tile = Tile(e, Model, 32);
        DockPanel.SetDock(tile, Dock.Left);
        row.Children.Add(tile);
        var text = Stack(1, Text(e.Name, 14, wrap: false), Small(sub));
        ((TextBlock)text.Children[1]).TextWrapping = TextWrapping.NoWrap;
        text.Margin = new Thickness(12, 0, 0, 0);
        text.VerticalAlignment = VerticalAlignment.Center;
        row.Children.Add(text);
        var b = new Button
        {
            Content = row,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Background = Brushes.Transparent,
            Padding = new Thickness(10, 8, 10, 8),
            Cursor = Cursors.Hand,
            Template = RowTemplate(),
        };
        b.Click += (_, _) => Pick(e);
        if (e.Kind == EntryKind.Login)
            b.ContextMenu = Menu(("Copy username", () => { if (e.Username != null) Model.CopyPlain(e.Username, "Username"); }),
                ("Copy password", () => { var i = e.Fields.FindIndex(f => f.Kind == FieldKind.Password); if (i >= 0) Model.Copy(e, i); }));
        return b;
    }

    static ContextMenu Menu(params (string Title, Action Do)[] items)
    {
        var m = new ContextMenu();
        foreach (var (t, a) in items)
        {
            var i = new MenuItem { Header = t };
            i.Click += (_, _) => a();
            m.Items.Add(i);
        }
        return m;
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
        body.Children.Add(Row(12, Tile(e, Model, 52),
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
