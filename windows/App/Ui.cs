// Small builders for the panel's controls, so the views read top to bottom.
// Brand colours match macos/.../Design.swift.

using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using NinetyNine.VaultKit;

namespace NinetyNine.App;

public static class Ui
{
    public static readonly Brush Navy = Freeze(new SolidColorBrush(Color.FromRgb(13, 28, 74)));
    public static readonly Brush Gold = Freeze(new SolidColorBrush(Color.FromRgb(250, 189, 0)));
    public static readonly Brush Label = Freeze(new SolidColorBrush(Color.FromRgb(41, 69, 158)));
    public static readonly Brush Muted = Freeze(new SolidColorBrush(Color.FromRgb(110, 110, 120)));
    public static readonly Brush Faint = Freeze(new SolidColorBrush(Color.FromRgb(244, 244, 246)));
    public static readonly Brush Line = Freeze(new SolidColorBrush(Color.FromRgb(225, 225, 230)));
    public static readonly Brush Danger = Freeze(new SolidColorBrush(Color.FromRgb(200, 40, 40)));
    public static readonly Brush Warn = Freeze(new SolidColorBrush(Color.FromRgb(214, 120, 0)));
    public static readonly Brush Ok = Freeze(new SolidColorBrush(Color.FromRgb(30, 140, 70)));
    public static readonly Brush BandGrey = Freeze(new SolidColorBrush(Color.FromRgb(236, 236, 236)));
    /// Brand.label at 45%: the focus ring of fields.
    public static readonly Brush FocusRing = Freeze(new SolidColorBrush(Color.FromArgb(115, 41, 69, 158)));
    public static readonly Brush GoldTint = Freeze(new SolidColorBrush(Color.FromArgb(31, 250, 189, 0)));
    public static readonly Brush GoldSoft = Freeze(new SolidColorBrush(Color.FromArgb(102, 250, 189, 0)));
    public static readonly Brush GoldEdge = Freeze(new SolidColorBrush(Color.FromArgb(178, 250, 189, 0)));
    public static readonly Brush Hover = Freeze(new SolidColorBrush(Color.FromArgb(15, 0, 0, 0)));
    public static readonly FontFamily Mono = new("Cascadia Mono, Consolas");
    public static readonly FontFamily Glyphs = new("Segoe Fluent Icons, Segoe MDL2 Assets");

    static Brush Freeze(SolidColorBrush b) { b.Freeze(); return b; }

    public static TextBlock Text(string s, double size = 13, bool bold = false, Brush? color = null, bool wrap = true) => new()
    {
        Text = s,
        FontSize = size,
        FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
        Foreground = color ?? Brushes.Black,
        TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap,
        TextTrimming = wrap ? TextTrimming.None : TextTrimming.CharacterEllipsis,
    };

    public static TextBlock Small(string s, Brush? color = null) => Text(s, 12, color: color ?? Muted);

    public static ComboBox StorageModePicker()
    {
        var picker = new ComboBox { ItemsSource = new[] { "A/B", "Single bank" }, SelectedIndex = 0 };
        System.Windows.Automation.AutomationProperties.SetName(picker, "Storage mode");
        return picker;
    }

    public static string StorageModeDetail(bool singleBank) => singleBank
        ? "Up to 47 KiB. An interrupted save can make the vault unreadable. Keep an encrypted backup."
        : "Up to 23 KiB. Saves alternate between banks so an interrupted save can be recovered.";

    public static byte? ParsePasswordAttemptLimit(TextBox field) =>
        byte.TryParse(field.Text, out var count) && count > 0 ? count : null;

    public static StackPanel PasswordAttemptLimitField(TextBox field)
    {
        System.Windows.Automation.AutomationProperties.SetName(field, "Failed password attempt limit");
        var detail = Small("This YubiKey blocks permanently after that many consecutive wrong master passwords.");
        field.TextChanged += (_, _) =>
        {
            bool valid = ParsePasswordAttemptLimit(field) != null;
            detail.Text = valid ? "This YubiKey blocks permanently after that many consecutive wrong master passwords."
                : "Enter a whole number from 1 to 255.";
            detail.Foreground = valid ? Muted : Danger;
        };
        return Labelled("failed password attempt limit", Stack(6, field, detail));
    }

    public static StackPanel Stack(double gap, params UIElement[] children)
    {
        var p = new StackPanel();
        foreach (var c in children)
        {
            if (c is FrameworkElement fe && p.Children.Count > 0) fe.Margin = new Thickness(fe.Margin.Left, fe.Margin.Top + gap, fe.Margin.Right, fe.Margin.Bottom);
            p.Children.Add(c);
        }
        return p;
    }

    public static StackPanel Row(double gap, params UIElement[] children)
    {
        var p = new StackPanel { Orientation = Orientation.Horizontal };
        foreach (var c in children)
        {
            if (c is FrameworkElement fe && p.Children.Count > 0) fe.Margin = new Thickness(fe.Margin.Left + gap, fe.Margin.Top, fe.Margin.Right, fe.Margin.Bottom);
            p.Children.Add(c);
        }
        return p;
    }

    /// Pill button: gold and bold when prominent, grey otherwise.
    public static Button Button(string title, Action onClick, bool prominent = true, bool full = false)
    {
        var b = new Button
        {
            Content = title,
            Padding = new Thickness(14, 6, 14, 6),
            FontSize = 13,
            FontWeight = prominent ? FontWeights.SemiBold : FontWeights.Normal,
            Background = prominent ? Gold : Faint,
            Foreground = prominent ? Navy : Brushes.Black,
            BorderThickness = new Thickness(0),
            Cursor = Cursors.Hand,
            HorizontalAlignment = full ? HorizontalAlignment.Stretch : HorizontalAlignment.Left,
            Template = PillTemplate(),
        };
        b.Click += (_, _) => onClick();
        return b;
    }

    /// A small text button without a background (icons are glyphs from Segoe Fluent / MDL2).
    public static Button Icon(string glyph, string tip, Action onClick, double size = 14)
    {
        var b = new Button
        {
            Content = new TextBlock { Text = glyph, FontFamily = Glyphs, FontSize = size, Foreground = Muted },
            ToolTip = tip,
            Padding = new Thickness(6, 4, 6, 4),
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Cursor = Cursors.Hand,
            VerticalAlignment = VerticalAlignment.Center,
            Template = PillTemplate(),
        };
        b.Click += (_, _) => onClick();
        return b;
    }

    static ControlTemplate? pill;

    static ControlTemplate PillTemplate()
    {
        if (pill != null) return pill;
        var border = new FrameworkElementFactory(typeof(Border));
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(8));
        border.SetBinding(Border.BackgroundProperty, new System.Windows.Data.Binding("Background") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
        border.SetBinding(Border.PaddingProperty, new System.Windows.Data.Binding("Padding") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
        var content = new FrameworkElementFactory(typeof(ContentPresenter));
        content.SetValue(ContentPresenter.HorizontalAlignmentProperty, HorizontalAlignment.Center);
        content.SetValue(ContentPresenter.VerticalAlignmentProperty, VerticalAlignment.Center);
        border.AppendChild(content);
        var t = new ControlTemplate(typeof(Button)) { VisualTree = border };
        var disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
        disabled.Setters.Add(new Setter(UIElement.OpacityProperty, 0.45));
        var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hover.Setters.Add(new Setter(UIElement.OpacityProperty, 0.85));
        t.Triggers.Add(disabled);
        t.Triggers.Add(hover);
        return pill = t;
    }

    public static TextBox Field(string value = "", string? hint = null, bool mono = false)
    {
        var t = new TextBox
        {
            Text = value,
            FontSize = 14,
            Padding = new Thickness(6, 5, 6, 5),
            BorderBrush = Line,
            VerticalContentAlignment = VerticalAlignment.Center,
        };
        if (mono) t.FontFamily = Mono;
        if (hint != null) Hint(t, hint);
        return t;
    }

    public static PasswordBox Secret(string? hint = null)
    {
        var p = new PasswordBox { FontSize = 14, Padding = new Thickness(6, 5, 6, 5), BorderBrush = Line, VerticalContentAlignment = VerticalAlignment.Center };
        if (hint != null) p.ToolTip = hint;
        return p;
    }

    /// Grey placeholder text while a text box is empty.
    public static void Hint(TextBox t, string hint)
    {
        var brush = new VisualBrush
        {
            Stretch = Stretch.None,
            AlignmentX = AlignmentX.Left,
            AlignmentY = AlignmentY.Center,
            // White behind the hint, wider and taller than any field (clipped).
            Visual = new Border
            {
                Background = Brushes.White, Width = 2000, Height = 200, Padding = new Thickness(8, 0, 0, 0),
                Child = new TextBlock { Text = hint, Foreground = Brushes.Gray, FontSize = t.FontSize, VerticalAlignment = VerticalAlignment.Center },
            },
        };
        void Update() => t.Background = t.Text.Length == 0 ? brush : Brushes.White;
        t.TextChanged += (_, _) => Update();
        Update();
    }

    /// Labelled block: small blue label above the control.
    public static StackPanel Labelled(string label, UIElement control) =>
        Stack(3, Text(label.ToLowerInvariant(), 12, color: Label), control);

    /// White rounded card around rows, with thin dividers.
    public static Border Card(params UIElement[] rows)
    {
        var p = new StackPanel();
        foreach (var r in rows)
        {
            if (p.Children.Count > 0) p.Children.Add(new Border { Height = 1, Background = Line });
            p.Children.Add(r);
        }
        return new Border
        {
            Child = p,
            Background = Brushes.White,
            BorderBrush = Line,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
        };
    }

    public static Border Pad(UIElement e, double h = 14, double v = 9) => new() { Child = e, Padding = new Thickness(h, v, h, v) };

    /// Header bar with a back button, a title and optional trailing controls.
    public static DockPanel Header(string title, Action? back, params UIElement[] trailing)
    {
        var d = new DockPanel { Margin = new Thickness(8, 8, 8, 8), LastChildFill = true };
        if (back != null)
        {
            var b = Icon("", "Back", back);
            DockPanel.SetDock(b, Dock.Left);
            d.Children.Add(b);
        }
        var right = Row(2, trailing);
        DockPanel.SetDock(right, Dock.Right);
        d.Children.Add(right);
        var t = Text(title, 15, bold: true, wrap: false);
        t.VerticalAlignment = VerticalAlignment.Center;
        t.Margin = new Thickness(back == null ? 8 : 4, 0, 0, 0);
        d.Children.Add(t);
        return d;
    }

    public static ImageSource Logo { get; } = Load("logo.png");

    public static ImageSource Load(string resource)
    {
        var img = new BitmapImage(new Uri($"pack://application:,,,/{resource}"));
        img.Freeze();
        return img;
    }

    public static Image LogoImage(double size) => new() { Source = Logo, Width = size, Height = size };

    public static ImageSource? Png(byte[] png)
    {
        try
        {
            var img = new BitmapImage();
            img.BeginInit();
            img.StreamSource = new System.IO.MemoryStream(png);
            img.CacheOption = BitmapCacheOption.OnLoad;
            img.EndInit();
            img.Freeze();
            return img;
        }
        catch { return null; }
    }

    /// Muted monogram colours (the macOS tile palette: blue, indigo, teal,
    /// green, orange, pink, purple, brown).
    static readonly Color[] Palette =
    {
        Color.FromRgb(0, 122, 255), Color.FromRgb(88, 86, 214), Color.FromRgb(48, 176, 199), Color.FromRgb(52, 199, 89),
        Color.FromRgb(255, 149, 0), Color.FromRgb(255, 45, 85), Color.FromRgb(175, 82, 222), Color.FromRgb(162, 132, 94),
    };

    /// djb2 over the lowercased name, as in Design.swift's tileColor.
    static Color TileColor(string s)
    {
        uint h = 5381;
        foreach (var r in s.ToLowerInvariant().EnumerateRunes()) h = unchecked(h * 33 + (uint)r.Value);
        return Palette[h % (uint)Palette.Length];
    }

    static string KindGlyph(int kind) => kind switch
    {
        EntryKind.Card => "",      // payment card
        EntryKind.Note => "",      // note
        EntryKind.Identity => "",  // contact card
        EntryKind.Custom => "",    // grid
        _ => "",                   // key
    };

    /// The item's icon: its site's favicon; else a coloured monogram for
    /// logins and a grey tile with the kind's symbol otherwise (KindTile).
    public static FrameworkElement Tile(EntryInfo e, AppModel model, double size = 32) =>
        Tile(e.Kind, e.Name, e.Hosts.FirstOrDefault(), model, size);

    public static FrameworkElement Tile(int kind, string name, string? host, AppModel model, double size = 32)
    {
        if (host != null && model.Icons.TryGetValue(host, out var png) && Png(png) is { } src)
            return new Image { Source = src, Width = size, Height = size };
        var radius = new CornerRadius(size * 0.22);
        var trimmed = name.Trim();
        if (kind == EntryKind.Login && trimmed.Length > 0)
            return new Border
            {
                Width = size, Height = size, CornerRadius = radius,
                Background = new SolidColorBrush(TileColor(name)) { Opacity = 0.9 },
                Child = new TextBlock
                {
                    Text = char.ToUpperInvariant(trimmed[0]).ToString(), Foreground = Brushes.White, FontWeight = FontWeights.SemiBold,
                    FontSize = size * 0.5, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
                },
            };
        return new Border
        {
            Width = size, Height = size, CornerRadius = radius, Background = Freeze(new SolidColorBrush(Color.FromArgb(15, 0, 0, 0))),
            Child = new TextBlock
            {
                Text = KindGlyph(kind), FontFamily = Glyphs, Foreground = Muted, FontSize = size * 0.45,
                HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
            },
        };
    }

    static ControlTemplate? row;

    /// List rows: a rounded grey background on hover, as on macOS.
    public static ControlTemplate RowTemplate()
    {
        if (row != null) return row;
        var border = new FrameworkElementFactory(typeof(Border), "bg");
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(8));
        border.SetValue(Border.BackgroundProperty, Brushes.Transparent);
        border.SetBinding(Border.PaddingProperty, new System.Windows.Data.Binding("Padding") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
        var content = new FrameworkElementFactory(typeof(ContentPresenter));
        content.SetValue(ContentPresenter.HorizontalAlignmentProperty, HorizontalAlignment.Stretch);
        border.AppendChild(content);
        var t = new ControlTemplate(typeof(Button)) { VisualTree = border };
        var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hover.Setters.Add(new Setter(Border.BackgroundProperty, Hover, "bg"));
        var focus = new Trigger { Property = UIElement.IsKeyboardFocusedProperty, Value = true };
        focus.Setters.Add(new Setter(Border.BackgroundProperty, Hover, "bg"));
        t.Triggers.Add(hover);
        t.Triggers.Add(focus);
        return row = t;
    }

    public static ScrollViewer Scroll(UIElement content) => new()
    {
        Content = content,
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
    };
}

