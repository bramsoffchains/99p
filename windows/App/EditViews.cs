// Edit / create an item, Settings (backups, import, export), backup YubiKeys.

using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using NinetyNine.VaultKit;
using NinetyNine.VaultKit.Bridge;
using static NinetyNine.App.Ui;

namespace NinetyNine.App;

public sealed class EditView : View
{
    sealed class FieldRow
    {
        public int Kind;
        public string? Label;
        public Func<string> Value = () => "";
        public Func<string?> GetLabel = () => null;
    }

    readonly EntryInfo? entry;
    readonly int kind;
    readonly TextBox name = Field(hint: "Enter a title");
    readonly StackPanel fields = new(), sites = new();
    readonly List<FieldRow> rows = new();
    readonly List<TextBox> siteBoxes = new();
    readonly Button save;

    public EditView(AppModel m, EntryInfo? e, int kind) : base(m)
    {
        entry = e;
        this.kind = kind;
        var title = e != null ? "Edit item" : kind switch
        {
            EntryKind.Card => "New card", EntryKind.Note => "New secure note", EntryKind.Identity => "New identity", _ => "New login",
        };
        save = Button(e == null && Model.Fill != null ? "Fill & Save" : "Save", Save);
        var header = Header(title, () => Model.Go(e != null ? new Route.Detail(e.Id) : new Route.List()), save);
        name.FontSize = 17;
        name.TextChanged += (_, _) => Update();

        var body = new StackPanel { Margin = new Thickness(16, 4, 16, 20) };
        if (kind != EntryKind.Identity) body.Children.Add(name); // identities are named after the person
        fields.Margin = new Thickness(0, 12, 0, 0);
        body.Children.Add(fields);
        if (kind == EntryKind.Login)
        {
            sites.Margin = new Thickness(0, 12, 0, 0);
            body.Children.Add(sites);
            var addSite = Button("Add another website", () => AddSite(""), prominent: false);
            addSite.Margin = new Thickness(0, 6, 0, 0);
            body.Children.Add(addSite);
        }
        var more = Button("Add more…", () => { }, prominent: false);
        more.Margin = new Thickness(0, 12, 0, 0);
        more.Click += (_, _) => MoreMenu(more);
        body.Children.Add(more);

        var d = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        d.Children.Add(header);
        d.Children.Add(Scroll(body));
        Root = d;
        Focus = kind == EntryKind.Identity ? null : name;
        _ = Load();
    }

    async Task Load()
    {
        if (entry is not { } e)
        {
            foreach (var k in Template()) AddRow(k, null, k == FieldKind.Password ? PasswordGenerator.Make() ?? "" : "");
            if (kind == EntryKind.Login && Model.Fill is { } req)
            {
                name.Text = req.SiteName;
                AddSite(req.Site.Website);
                if (req.Password != null) SetValue(FieldKind.Password, req.Password);
                if (req.Username != null) SetValue(FieldKind.Username, req.Username);
                Model.PreviewFill(Value(FieldKind.Password) ?? "");
            }
            if (siteBoxes.Count == 0 && kind == EntryKind.Login) AddSite("");
            Update();
            return;
        }
        name.Text = e.Name;
        foreach (var h in e.Hosts) AddSite(h);
        foreach (var f in e.Fields.Where(f => f.Kind == FieldKind.WebsiteOrigin && f.Value != null))
            AddSite(f.Value!);
        if (siteBoxes.Count == 0 && kind == EntryKind.Login) AddSite("");
        for (var i = 0; i < e.Fields.Count; i++)
        {
            var f = e.Fields[i];
            if (f.Kind == FieldKind.WebsiteOrigin) continue;
            var v = f.Secret ? await Model.Reveal(e, i) ?? "" : f.Value ?? "";
            AddRow(f.Kind, f.Label, v);
        }
        // Offer the template's missing fields too (e.g. add TOTP later).
        foreach (var k in Template().Where(k => rows.All(r => r.Kind != k))) AddRow(k, null, "");
        Update();
    }

    int[] Template() => kind switch
    {
        EntryKind.Card => new[] { FieldKind.CardHolder, FieldKind.CardNumber, FieldKind.CardExpiry, FieldKind.CardCvv, FieldKind.Note },
        EntryKind.Note => new[] { FieldKind.Note },
        EntryKind.Identity => new[] { FieldKind.FirstName, FieldKind.LastName, FieldKind.Email, FieldKind.Phone, FieldKind.Street,
            FieldKind.City, FieldKind.Postcode, FieldKind.Region, FieldKind.Country, FieldKind.Note },
        EntryKind.Login => new[] { FieldKind.Username, FieldKind.Password, FieldKind.Note },
        _ => Array.Empty<int>(),
    };

    static string Placeholder(int k) => k switch
    {
        FieldKind.Username => "Username or email",
        FieldKind.Totp => "otpauth:// link or secret (optional)",
        FieldKind.CardExpiry => "YYYY-MM",
        FieldKind.Email => "name@example.com",
        FieldKind.Country => "e.g. FR or France",
        _ => FieldKind.Name(k),
    };

    readonly Dictionary<int, Action<string>> setters = new();

    void SetValue(int k, string v)
    {
        if (setters.TryGetValue(k, out var set)) set(v);
    }

    string? Value(int k) => rows.FirstOrDefault(r => r.Kind == k)?.Value();

    void AddRow(int k, string? label, string value)
    {
        var row = new FieldRow { Kind = k, Label = label };
        var custom = k is FieldKind.CustomText or FieldKind.CustomSecret;
        FrameworkElement input;
        if (k is FieldKind.Password or FieldKind.CustomSecret or FieldKind.CardCvv or FieldKind.Pin or FieldKind.CardNumber)
        {
            input = SecretInput(k, value, out var get, out var set);
            row.Value = get;
            setters[k] = set;
        }
        else
        {
            var multi = k is FieldKind.Note or FieldKind.Street;
            var t = Field(value, multi ? null : Placeholder(k), mono: k == FieldKind.Totp);
            if (multi)
            {
                t.AcceptsReturn = true;
                t.TextWrapping = TextWrapping.Wrap;
                t.MinHeight = k == FieldKind.Note ? 70 : 0;
            }
            if (k is FieldKind.FirstName or FieldKind.LastName) t.TextChanged += (_, _) => Update();
            row.Value = () => t.Text;
            setters[k] = v => t.Text = v;
            input = t;
        }
        UIElement labelEl;
        if (custom)
        {
            var lt = Field(label ?? "", "label");
            lt.FontSize = 12;
            row.GetLabel = () => lt.Text.Trim().Length == 0 ? null : lt.Text.Trim();
            labelEl = lt;
        }
        else
        {
            row.GetLabel = () => row.Label;
            labelEl = Text((label ?? FieldKind.Name(k)).ToLowerInvariant(), 12, color: Ui.Label);
        }
        var stack = Stack(3, labelEl, input);
        var dock = new DockPanel();
        Border? wrapper = null;
        if (custom || k == FieldKind.Totp)
        {
            var remove = Icon("", "Remove field", () => { rows.Remove(row); fields.Children.Remove(wrapper); });
            DockPanel.SetDock(remove, Dock.Right);
            dock.Children.Add(remove);
        }
        dock.Children.Add(stack);
        wrapper = new Border { Child = dock, Padding = new Thickness(0, 4, 0, 6) };
        // New fields go before the notes.
        var noteAt = rows.FindIndex(r => r.Kind == FieldKind.Note);
        if (noteAt >= 0 && k != FieldKind.Note)
        {
            rows.Insert(noteAt, row);
            fields.Children.Insert(noteAt, wrapper);
        }
        else
        {
            rows.Add(row);
            fields.Children.Add(wrapper);
        }
    }

    /// A password box with show and (for passwords) regenerate.
    FrameworkElement SecretInput(int k, string value, out Func<string> get, out Action<string> set)
    {
        var hidden = Secret();
        hidden.Password = value;
        var shown = Field(value, mono: true);
        shown.Visibility = Visibility.Collapsed;
        var showing = false;
        void Changed(string v)
        {
            if (k == FieldKind.Password && entry == null) Model.PreviewFill(v);
        }
        hidden.PasswordChanged += (_, _) => { if (!showing) { shown.Text = hidden.Password; Changed(hidden.Password); } };
        shown.TextChanged += (_, _) => { if (showing) { hidden.Password = shown.Text; Changed(shown.Text); } };
        var grid = new Grid();
        grid.Children.Add(hidden);
        grid.Children.Add(shown);
        var tools = new StackPanel { Orientation = Orientation.Horizontal };
        tools.Children.Add(Icon("", "Show", () =>
        {
            showing = !showing;
            shown.Visibility = showing ? Visibility.Visible : Visibility.Collapsed;
            hidden.Visibility = showing ? Visibility.Collapsed : Visibility.Visible;
        }));
        Action<string> setter = v =>
        {
            if (showing) shown.Text = v; else hidden.Password = v;
        };
        if (k == FieldKind.Password)
        {
            tools.Children.Add(Icon("", "Generate a new password", () => { if (PasswordGenerator.Make() is { } p) setter(p); }));
            tools.Children.Add(Icon("", "Generator options", () => GeneratorOptions(setter)));
        }
        var d = new DockPanel();
        DockPanel.SetDock(tools, Dock.Right);
        d.Children.Add(tools);
        d.Children.Add(grid);
        get = () => showing ? shown.Text : hidden.Password;
        set = setter;
        return d;
    }

    void GeneratorOptions(Action<string> set)
    {
        var p = Prefs.Current;
        var words = new CheckBox { Content = "Words instead of random characters", IsChecked = p.GenWords };
        var symbols = new CheckBox { Content = "Symbols", IsChecked = p.GenSymbols };
        var length = new Slider { Minimum = 8, Maximum = 64, Value = p.GenLength, Width = 200, IsSnapToTickEnabled = true, TickFrequency = 1 };
        var lengthText = Small("");
        void Refresh() => lengthText.Text = words.IsChecked == true ? $"{Math.Max(3, (int)length.Value / 4)} words" : $"{(int)length.Value} characters";
        length.ValueChanged += (_, _) => Refresh();
        words.Click += (_, _) => Refresh();
        Refresh();
        var win = new Window
        {
            Title = "Password generator", SizeToContent = SizeToContent.WidthAndHeight, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Owner = PanelWindow.Current, ShowInTaskbar = false,
        };
        var ok = Button("Generate", () =>
        {
            p.GenWords = words.IsChecked == true;
            p.GenSymbols = symbols.IsChecked == true;
            p.GenLength = (int)length.Value;
            p.Save();
            if (PasswordGenerator.Make() is { } pw) set(pw);
            win.Close();
        });
        win.Content = new Border { Padding = new Thickness(16), Child = Stack(10, words, Row(8, length, lengthText), symbols, ok) };
        PanelWindow.Modal(() => win.ShowDialog());
    }

    void AddSite(string host)
    {
        var t = Field(host, "example.com or https://example.com:8443");
        siteBoxes.Add(t);
        sites.Children.Add(Labelled("website", t));
    }

    void MoreMenu(Button anchor)
    {
        var menu = new ContextMenu { PlacementTarget = anchor, Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom };
        void Add(string title, Action a)
        {
            var i = new MenuItem { Header = title };
            i.Click += (_, _) => a();
            menu.Items.Add(i);
        }
        if (kind == EntryKind.Login && rows.All(r => r.Kind != FieldKind.Totp)) Add("One-time code", () => AddRow(FieldKind.Totp, null, ""));
        Add("Text field", () => AddRow(FieldKind.CustomText, "text", ""));
        Add("Hidden field", () => AddRow(FieldKind.CustomSecret, "hidden", ""));
        menu.IsOpen = true;
    }

    /// Identities are named after the person: "First Last".
    string FinalName()
    {
        if (kind != EntryKind.Identity) return name.Text.Trim();
        return string.Join(" ", new[] { Value(FieldKind.FirstName), Value(FieldKind.LastName) }
            .Select(v => v?.Trim()).Where(v => !string.IsNullOrEmpty(v)));
    }

    public override void Update() => save.IsEnabled = FinalName().Length > 0 && !Model.Busy;

    async void Save()
    {
        if (FinalName().Length == 0 || Model.Busy) return;
        var origins = new List<string>();
        var draft = new EntryDraft { Id = entry?.Id, Kind = kind, Name = FinalName() };
        foreach (var value in siteBoxes.Select(b => b.Text.Trim()).Where(s => s.Length > 0))
        {
            if (BrowserSite.FromWebsite(value) is not { } site)
            {
                Model.Flash("Enter a hostname or an HTTPS website with a valid port.");
                return;
            }
            if (site.HasExplicitPort)
            {
                if (!origins.Contains(site.Origin)) origins.Add(site.Origin);
            }
            else if (!draft.Hosts.Contains(site.Host)) draft.Hosts.Add(site.Host);
        }
        foreach (var r in rows)
        {
            var v = r.Value();
            if (v.Length > 0) draft.Fields.Add(new EntryDraft.Field(r.Kind, r.GetLabel(), v));
        }
        foreach (var origin in origins) draft.Fields.Add(new EntryDraft.Field(FieldKind.WebsiteOrigin, null, origin));
        await Model.Save(draft);
    }
}

// MARK: settings

public sealed class SettingsView : View
{
    readonly TextBlock passwordAttemptLimit = Text("", 13, bold: true);
    readonly ComboBox storageMode = StorageModePicker();
    readonly TextBlock storageDetail = Small("");

    public SettingsView(AppModel m) : base(m)
    {
        var p = Prefs.Current;
        var autoLock = new ComboBox { Width = 100, VerticalAlignment = VerticalAlignment.Center };
        foreach (var (t, v) in new[] { ("1 min", 1), ("5 min", 5), ("15 min", 15), ("30 min", 30), ("1 hour", 60), ("Never", 0) })
        {
            autoLock.Items.Add(new ComboBoxItem { Content = t, Tag = v });
            if (v == p.AutoLockMinutes) autoLock.SelectedIndex = autoLock.Items.Count - 1;
        }
        autoLock.SelectionChanged += (_, _) =>
        {
            if (autoLock.SelectedItem is ComboBoxItem { Tag: int v }) { p.AutoLockMinutes = v; p.Save(); }
        };
        var lockRow = new DockPanel();
        DockPanel.SetDock(autoLock, Dock.Right);
        lockRow.Children.Add(autoLock);
        lockRow.Children.Add(Stack(2, Text("Auto-lock", 13, bold: true), Small("Locks the vault when you haven't used it for a while.")));
        storageMode.SelectionChanged += (_, _) => ChangeStorageMode();

        var body = Stack(16,
            Group("Security", Pad(lockRow), Pad(Stack(4, passwordAttemptLimit,
                Small("Set the failed password attempt limit during vault setup or when cloning to a new YubiKey.")))),
            Group("Browser", Action("Add the browser extension", "Logins offered and filled right in the page, in Chrome or Edge.", ExtensionSetup)),
            Group("Vault storage", Pad(Labelled("storage mode", Stack(6, storageMode, storageDetail)))),
            Group("Protect your vault",
                Action("Clone my YubiKey", "Copy the vault to a second YubiKey and keep it somewhere safe.", () => Model.Go(new Route.Backup())),
                Action("Save a backup file", "An encrypted file only your YubiKeys and master password can open.", SaveBackup)),
            Group("Bring passwords in",
                Action("Restore a backup file", "Merge a .99p backup into this vault.", RestoreBackup),
                Action("Import from another app", "From 1Password, Bitwarden or Chrome (CSV), or a 99passwords JSON file.", ImportOther),
                Action("Import Bitwarden JSON", "Logins from a plain or password-protected Bitwarden export.", ImportBitwarden)),
            Group("Take passwords out",
                Action("Export to another app", "An unencrypted CSV or JSON file, for moving to another password manager.", ExportOther)),
            Group("YubiKey", Action("Reset YubiKey PIV…", "Erase this key’s vault and other PIV data so you can set it up again.", () =>
            {
                if (Model.CurrentCard is { } card) PivResetDialog.Open(Model, card);
            })),
            Small($"99passwords {typeof(SettingsView).Assembly.GetName().Version?.ToString(3)} for Windows · MIT licence"));
        body.Margin = new Thickness(16, 4, 16, 20);
        var header = Header("Settings", () => Model.Go(new Route.List()));
        var d = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        d.Children.Add(header);
        d.Children.Add(Scroll(body));
        Root = d;
    }

    public override void Update()
    {
        passwordAttemptLimit.Text = Model.PasswordAttempts?.Limit is { } limit
            ? $"Failed password attempt limit · {limit}"
            : "Failed password attempt limit unavailable";
        var capacity = Model.Capacity;
        storageMode.IsEnabled = capacity != null && !Model.Busy;
        storageMode.SelectedIndex = capacity == null ? -1 : capacity.Mode == "single" ? 1 : 0;
        storageDetail.Text = capacity == null ? "" : StorageModeDetail(capacity.Mode == "single");
    }

    void ChangeStorageMode()
    {
        if (!storageMode.IsEnabled || Model.Capacity is not { } capacity || storageMode.SelectedIndex < 0) return;
        bool singleBank = storageMode.SelectedIndex == 1;
        if (singleBank == (capacity.Mode == "single")) return;
        Update();
        string mode = singleBank ? "Single bank" : "A/B";
        if (Confirm($"Switch storage to {mode}?\n\n{StorageModeDetail(singleBank)}\n\nSave an encrypted backup first and leave the YubiKey plugged in until the change finishes."))
            Model.SetSingleBank(singleBank);
    }

    static StackPanel Group(string title, params UIElement[] rows) =>
        Stack(6, Text(title.ToUpperInvariant(), 11, bold: true, color: Muted), Card(rows));

    static Button Action(string title, string detail, Action a)
    {
        var b = new Button
        {
            Content = Stack(2, Text(title, 13, bold: true), Small(detail)),
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Padding = new Thickness(14, 10, 14, 10),
            Cursor = System.Windows.Input.Cursors.Hand,
        };
        b.Click += (_, _) => a();
        return b;
    }

    static string Today => DateTime.Now.ToString("yyyy-MM-dd");

    static string? SavePath(string fileName, string filter)
    {
        var d = new SaveFileDialog { FileName = fileName, Filter = filter };
        return PanelWindow.Modal(() => d.ShowDialog(PanelWindow.Current)) == true ? d.FileName : null;
    }

    static string? OpenPath(string filter)
    {
        var d = new OpenFileDialog { Filter = filter };
        return PanelWindow.Modal(() => d.ShowDialog(PanelWindow.Current)) == true ? d.FileName : null;
    }

    static bool Confirm(string text) =>
        PanelWindow.Modal(() => MessageBox.Show(PanelWindow.Current!, text, "99passwords", MessageBoxButton.OKCancel, MessageBoxImage.Question)) == MessageBoxResult.OK;

    async void SaveBackup()
    {
        var withKey = PanelWindow.Modal(() => MessageBox.Show(PanelWindow.Current!,
            "Also make a printable recovery key?\n\nWith it, the file opens with your master password even if every YubiKey is lost. Keep it apart from the file.",
            "Save a backup file", MessageBoxButton.YesNoCancel, MessageBoxImage.Question));
        if (withKey == MessageBoxResult.Cancel) return;
        if (SavePath($"99passwords {Today}.99p", "99passwords backup (*.99p)|*.99p") is not { } path) return;
        var (ok, rk) = await Model.ExportBackup(path, withKey == MessageBoxResult.Yes);
        if (ok && rk != null) ShowRecoveryKey(rk);
    }

    void ShowRecoveryKey(string rk)
    {
        var box = Field(rk, mono: true);
        box.IsReadOnly = true;
        var win = new Window
        {
            Title = "Recovery key", SizeToContent = SizeToContent.WidthAndHeight, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Owner = PanelWindow.Current, ShowInTaskbar = false,
        };
        win.Content = new Border
        {
            Padding = new Thickness(16), MaxWidth = 420,
            Child = Stack(10,
                Text("Write this recovery key down and keep it somewhere safe. It is shown only this once.", 13),
                box,
                Row(8, Button("Copy", () => Model.CopySecret(rk, "Recovery key"), prominent: false), Button("Done", win.Close))),
        };
        PanelWindow.Modal(() => win.ShowDialog());
    }

    async void RestoreBackup()
    {
        if (OpenPath("99passwords backup (*.99p)|*.99p") is not { } path) return;
        var pass = Secret();
        var rk = Field(hint: "Recovery key (only if this YubiKey can't open it)", mono: true);
        var win = new Window
        {
            Title = "Restore a backup file", SizeToContent = SizeToContent.WidthAndHeight, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Owner = PanelWindow.Current, ShowInTaskbar = false,
        };
        var go = false;
        win.Content = new Border
        {
            Padding = new Thickness(16), Width = 380,
            Child = Stack(10,
                Text(Path.GetFileName(path), 13, bold: true),
                Labelled("master password when it was saved", pass),
                Labelled("recovery key", rk),
                Small("Without a recovery key, this YubiKey opens the file: touch it when it blinks."),
                Button("Restore", () => { go = true; win.Close(); })),
        };
        PanelWindow.Modal(() => win.ShowDialog());
        if (!go || pass.Password.Length == 0) return;
        await Model.ImportBackup(path, pass.Password, rk.Text.Trim().Length == 0 ? null : rk.Text.Trim());
    }

    async void ImportOther()
    {
        if (OpenPath("CSV or 99passwords JSON (*.csv;*.json)|*.csv;*.json") is not { } path) return;
        if (await Model.ImportFile(path) is { } r)
            ShowImportResult(r, bitwarden: false);
    }

    async void ImportBitwarden()
    {
        if (Model.Busy || OpenPath("Bitwarden JSON (*.json)|*.json") is not { } path) return;
        var pass = Secret();
        var win = new Window
        {
            Title = "Import Bitwarden JSON", SizeToContent = SizeToContent.WidthAndHeight, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Owner = PanelWindow.Current, ShowInTaskbar = false,
        };
        win.Content = new Border
        {
            Padding = new Thickness(16), Width = 380,
            Child = Stack(10,
                Text(Path.GetFileName(path), 13, bold: true),
                Small("For an encrypted file, choose Password protected when exporting from Bitwarden. Leave the password blank for plain JSON."),
                Labelled("export password", pass),
                Button("Import logins", () => win.DialogResult = true)),
        };
        if (PanelWindow.Modal(() => win.ShowDialog()) != true) { pass.Clear(); return; }
        string password = pass.Password;
        pass.Clear();
        if (await Model.ImportFile(path, password) is { } r)
            ShowImportResult(r, bitwarden: true);
    }

    static void ShowImportResult(ImportResult r, bool bitwarden)
    {
        var text = $"Imported {r.Imported} item{(r.Imported == 1 ? "" : "s")}.";
        if (r.Skipped.Count > 0)
        {
            string label = bitwarden ? "Item" : "Line";
            text += $"\n\nSkipped {r.Skipped.Count}\n"
                + string.Join("\n", r.Skipped.Take(10).Select(s => $"{label} {s.Line}: {s.Reason}"));
        }
        var cleanup = bitwarden ? "If you used a plaintext export, delete it when you're done."
            : "Delete the file you imported from when you're done.";
        PanelWindow.Modal(() => MessageBox.Show(PanelWindow.Current!, text + "\n\n" + cleanup, "Import"));
    }

    async void ExportOther()
    {
        var csv = PanelWindow.Modal(() => MessageBox.Show(PanelWindow.Current!,
            "This writes every password in the clear, readable by anything on this PC.\n\nYes: CSV (logins only, for Chrome, 1Password, Bitwarden)\nNo: 99passwords JSON (everything)",
            "Export to another app", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning));
        if (csv == MessageBoxResult.Cancel) return;
        var format = csv == MessageBoxResult.Yes ? PlainFormat.Csv : PlainFormat.Json;
        var ext = format == PlainFormat.Csv ? "csv" : "json";
        if (SavePath($"99passwords {Today} UNENCRYPTED.{ext}", $"{ext.ToUpperInvariant()} (*.{ext})|*.{ext}") is not { } path) return;
        if (!Confirm("Save the unencrypted file now? Delete it as soon as you have imported it elsewhere.")) return;
        await Model.ExportPlain(path, format);
    }

    /// The extension is not in the Chrome Web Store yet: "Load unpacked" with the bundled copy.
    void ExtensionSetup()
    {
        var folder = Path.Combine(AppContext.BaseDirectory, "extension");
        var exists = Directory.Exists(folder);
        var win = new Window
        {
            Title = "Add the browser extension", SizeToContent = SizeToContent.WidthAndHeight, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Owner = PanelWindow.Current, ShowInTaskbar = false,
        };
        win.Content = new Border
        {
            Padding = new Thickness(16), Width = 400,
            Child = Stack(10,
                Text("The extension offers your logins right in the page, fills them and saves new ones.", 13),
                Text("1. In Chrome, open chrome://extensions (Edge: edge://extensions).", 13),
                Text("2. Turn on Developer mode.", 13),
                Text("3. Click Load unpacked and pick the extension folder.", 13),
                exists ? Row(8,
                    Button("Show folder", () => Process.Start("explorer.exe", $"\"{folder}\""), prominent: false),
                    Button("Copy path", () => Model.CopyPlain(folder, "Folder path"), prominent: false))
                    : Small("The extension folder is missing from this install."),
                Button("Done", win.Close)),
        };
        PanelWindow.Modal(() => win.ShowDialog());
    }
}

// MARK: backup keys

public sealed class BackupView : View
{
    readonly StackPanel known = new(), others = new();

    public BackupView(AppModel m) : base(m)
    {
        var header = Header("Backup YubiKeys", () => Model.Go(new Route.Settings()), Icon("", "Look again", () => _ = Refresh()));
        var body = Stack(14,
            Text("A backup YubiKey holds a full copy of this vault. Plug one in to clone this vault onto it, or to bring it up to date.", 12.5, color: Muted),
            Text("KEYS WITH THIS VAULT", 11, bold: true, color: Muted), known,
            Text("PLUGGED IN", 11, bold: true, color: Muted), others);
        body.Margin = new Thickness(16, 4, 16, 20);
        var d = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        d.Children.Add(header);
        d.Children.Add(Scroll(body));
        Root = d;
        _ = Refresh();
    }

    List<CardInfo> plugged = new();

    async Task Refresh()
    {
        await Model.LoadKnownKeys();
        plugged = await Model.OtherCards();
        Render();
    }

    void Render()
    {
        known.Children.Clear();
        if (Model.KnownKeys is { } kk)
            known.Children.Add(Card(kk.Keys.Select(k => (UIElement)Pad(Stack(2,
                Text($"{k.Label} · {k.Serial}{(k.This ? " (this key)" : "")}", 13, bold: true),
                Small(k.This ? "In use now" : kk.IsBehind(k) ? "Behind: plug it in and sync" : "Up to date",
                    kk.IsBehind(k) ? Warn : Muted)))).ToArray()));
        others.Children.Clear();
        if (plugged.Count == 0) others.Children.Add(Small("No other YubiKey plugged in."));
        foreach (var c in plugged)
        {
            var label = Field($"Backup {c.Serial}");
            var attempts = Field((Model.PasswordAttempts?.Limit ?? byte.MaxValue).ToString());
            var clone = Button("Clone this vault onto it", async () =>
            {
                if (ParsePasswordAttemptLimit(attempts) is { } limit && await Model.CloneTo(c, label.Text.Trim(), limit))
                    await Refresh();
            });
            attempts.TextChanged += (_, _) => clone.IsEnabled = ParsePasswordAttemptLimit(attempts) != null;
            UIElement action = c.HasVault
                ? Button("Sync", async () => { await Model.Sync(c); await Refresh(); })
                : Stack(6, Labelled("name", label), PasswordAttemptLimitField(attempts), clone);


            others.Children.Add(Card(Pad(Stack(6,
                Text($"YubiKey {c.Serial}", 13, bold: true),
                Small(c.HasVault ? "Has a vault: syncing merges both ways (touch it when it blinks)." : "Empty: cloning writes this vault to it. No touch needed."),
                action))));
        }
    }
}
