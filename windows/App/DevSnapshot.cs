// Developer aid (debug builds only): with P99_MOCK=1 and P99_SNAPSHOT=<dir>,
// walks the panel through its screens on mock YubiKeys, saves each one as a
// PNG and quits. Lets the UI be checked without a YubiKey or a display.

#if DEBUG
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using NinetyNine.VaultKit;

namespace NinetyNine.App;

static class DevSnapshot
{
    public static async void Run(AppModel model, PanelWindow panel, string dir)
    {
        Directory.CreateDirectory(dir);
        panel.Present();
        async Task Shot(string name, int waitMs = 600)
        {
            await Task.Delay(waitMs);
            var root = (FrameworkElement)panel.Content;
            var dpi = VisualTreeHelper.GetDpi(panel);
            var bmp = new RenderTargetBitmap((int)(root.ActualWidth * dpi.DpiScaleX), (int)(root.ActualHeight * dpi.DpiScaleY),
                96 * dpi.DpiScaleX, 96 * dpi.DpiScaleY, PixelFormats.Pbgra32);
            var bg = new DrawingVisual();
            using (var dc = bg.RenderOpen()) dc.DrawRectangle(panel.Background, null, new Rect(0, 0, root.ActualWidth, root.ActualHeight));
            bmp.Render(bg);
            bmp.Render(root);
            var enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(bmp));
            using var f = File.Create(Path.Combine(dir, name + ".png"));
            enc.Save(f);
        }
        while (model.Screen == Screen.NoCard) await Task.Delay(200);
        await Shot("1-unlock");
        model.Unlock("correct horse battery staple");
        await Task.Delay(300);
        await Shot("2-touch", 200);
        while (model.Screen != Screen.Unlocked) await Task.Delay(200);
        await Shot("3-list");
        if (model.Entries.FirstOrDefault(e => e.Name == "GitHub") is { } gh)
        {
            model.Go(new Route.Detail(gh.Id));
            await Shot("4-detail", 1500);
            model.Go(new Route.Edit(gh.Id, gh.Kind));
            await Shot("5-edit", 1000);
        }
        model.Go(new Route.Edit(null, EntryKind.Identity));
        await Shot("6-new-identity");
        model.Go(new Route.Settings());
        await Shot("7-settings");
        model.Go(new Route.Backup());
        await Shot("8-backup", 1500);
        model.Lock();
        Vault.SetMockPresent("mock:0", false);
        Vault.SetMockPresent("mock:1", false);
        await model.RefreshCards();
        await Shot("9-no-card");
        Application.Current.Shutdown();
    }
}
#endif
