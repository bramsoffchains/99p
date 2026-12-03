// The panel that opens from the tray icon, like the macOS menu bar panel: a
// borderless window above the notification area that hides when it loses
// focus (unless a dialog of ours is open).

using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using static NinetyNine.App.Ui;

namespace NinetyNine.App;

public sealed class PanelWindow : Window
{
    public static PanelWindow? Current { get; private set; }
    static int modal;
    readonly AppModel model;
    readonly ContentControl host = new();
    readonly Border touch, status;
    readonly TextBlock statusText = Small("");
    readonly ProgressBar busy = new() { IsIndeterminate = true, Height = 3, BorderThickness = new Thickness(0), Foreground = Gold, Background = Brushes.Transparent };
    View? view;
    public event Action? Hidden;

    /// Runs a dialog without the panel hiding behind it.
    public static T Modal<T>(Func<T> f)
    {
        modal++;
        try { return f(); }
        finally { modal--; }
    }

    public PanelWindow(AppModel m)
    {
        Current = this;
        model = m;
        Title = "99passwords";
        Width = 380;
        Height = 600;
        WindowStyle = WindowStyle.None;
        ResizeMode = ResizeMode.NoResize;
        ShowInTaskbar = false;
        Topmost = true;
        Background = Brushes.White;
        BorderBrush = Line;
        BorderThickness = new Thickness(1);
        FontFamily = new FontFamily("Segoe UI Variable Text, Segoe UI");
        Icon = Load("app.ico");

        touch = new Border
        {
            Background = Gold, Padding = new Thickness(14, 10, 14, 10),
            Child = Text("Touch your YubiKey now. It is blinking.", 13, bold: true, color: Navy),
        };
        status = new Border { Padding = new Thickness(14, 8, 14, 8), Child = statusText, BorderBrush = Line, BorderThickness = new Thickness(0, 1, 0, 0) };
        status.MouseLeftButtonUp += (_, _) => { model.Error = null; Refresh(); };
        var g = new Grid();
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetRow(touch, 1);
        Grid.SetRow(host, 2);
        Grid.SetRow(status, 3);
        g.Children.Add(busy);
        g.Children.Add(touch);
        g.Children.Add(host);
        g.Children.Add(status);
        Content = g;

        // Any input in the panel counts as activity for the idle lock.
        PreviewKeyDown += (_, _) => model.Touch();
        PreviewMouseDown += (_, _) => model.Touch();
        PreviewKeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Escape) HidePanel(); };
        Deactivated += (_, _) => { if (modal == 0) HidePanel(); };
        SourceInitialized += (_, _) => RoundCorners();
        model.Changed += routeChanged =>
        {
            if (routeChanged) Swap(); else Refresh();
        };
        Swap();
    }

    View Make() => model.Screen switch
    {
        Screen.NoCard => new NoCardView(model),
        Screen.Setup when model.SetupCard is { } c => new SetupView(model, c),
        Screen.Setup => new NoCardView(model),
        Screen.Locked => new UnlockView(model),
        Screen.ResettingPiv => new ResettingPivView(model),
        _ => model.Route switch
        {
            Route.Detail d when model.Entry(d.Id) is { } e => new DetailView(model, e),
            Route.Edit ed => new EditView(model, ed.Id == null ? null : model.Entry(ed.Id), ed.Kind),
            Route.Settings => new SettingsView(model),
            Route.Backup => new BackupView(model),
            _ => new ListView(model),
        },
    };

    string Key() => $"{model.Screen}|{model.Route}|{model.SetupCard?.Id}";
    string? shownKey;

    /// Rebuilds the screen if the screen or route really changed.
    void Swap()
    {
        var key = Key();
        if (key != shownKey || view == null)
        {
            view?.Closed();
            view = Make();
            shownKey = key;
            host.Content = view.Root;
            if (IsVisible) Dispatcher.BeginInvoke(() => view?.Focus?.Focus());
        }
        FitHeight();
        Refresh();
    }

    /// Short while locked, full size once unlocked, like the macOS panel.
    void FitHeight()
    {
        var h = model.Screen is Screen.Locked or Screen.NoCard or Screen.ResettingPiv ? 355 : 560;
        if (Height == h) return;
        Height = h;
        if (IsVisible) Top = SystemParameters.WorkArea.Bottom - Height - 12;
    }

    void Refresh()
    {
        view?.Update();
        busy.Visibility = model.Busy && view is not UnlockView ? Visibility.Visible : Visibility.Collapsed;
        // The unlock screen shows its own prompt in place of the field.
        touch.Visibility = model.TouchPrompt && view is not UnlockView ? Visibility.Visible : Visibility.Collapsed;
        if (model.Error is { } err)
        {
            statusText.Text = err + "  (click to dismiss)";
            statusText.Foreground = Danger;
            status.Visibility = Visibility.Visible;
        }
        else if (model.Toast is { } t)
        {
            statusText.Text = t;
            statusText.Foreground = Muted;
            status.Visibility = Visibility.Visible;
        }
        else status.Visibility = Visibility.Collapsed;
    }

    /// Shows the panel above the notification area, bottom right.
    public void Present()
    {
        var wa = SystemParameters.WorkArea;
        Left = wa.Right - Width - 12;
        Top = wa.Bottom - Height - 12;
        Show();
        Activate();
        Dispatcher.BeginInvoke(() => view?.Focus?.Focus());
    }

    public void HidePanel()
    {
        if (!IsVisible) return;
        Hide();
        Hidden?.Invoke();
    }

    public void Toggle()
    {
        if (IsVisible) HidePanel(); else Present();
    }

    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    /// Windows 11 rounded corners (ignored on Windows 10).
    void RoundCorners()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        var round = 2; // DWMWCP_ROUND
        _ = DwmSetWindowAttribute(hwnd, 33 /* DWMWA_WINDOW_CORNER_PREFERENCE */, ref round, sizeof(int));
    }
}
