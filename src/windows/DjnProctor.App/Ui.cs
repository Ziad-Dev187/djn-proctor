using System.Windows;
using DjnProctor.Core;
using System.Windows.Controls;
using System.Windows.Media;
using Brush = System.Windows.Media.Brush;
using Button = System.Windows.Controls.Button;
using TextBox = System.Windows.Controls.TextBox;
using ComboBox = System.Windows.Controls.ComboBox;
using CheckBox = System.Windows.Controls.CheckBox;

namespace DjnProctor.App;

public static class Ui
{
    public static readonly SolidColorBrush Bg = Hex("#0E1626");
    public static readonly SolidColorBrush Panel = Hex("#16213A");
    public static readonly SolidColorBrush Panel2 = Hex("#1C2A47");
    public static readonly SolidColorBrush Gold = Hex("#C9A227");
    public static readonly SolidColorBrush Text = Hex("#F2EDE3");
    public static readonly SolidColorBrush Muted = Hex("#9AA7BD");
    public static readonly SolidColorBrush Danger = Hex("#C0392B");
    public static readonly SolidColorBrush Ok = Hex("#3E9B6B");
    public static SolidColorBrush Hex(string h) =>
        new((Color)ColorConverter.ConvertFromString(h));

    public static TextBlock T(string text, double size = 14, bool bold = false, Brush? color = null, bool wrap = true) => new()
    {
        Text = text, FontSize = size, Foreground = color ?? Text, TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap,
        // Logical start alignment: right in Arabic, left in
        // English, never a hard-coded physical side.
        TextAlignment = L.Ar ? TextAlignment.Right : TextAlignment.Left,
        FontWeight = bold ? FontWeights.Bold : FontWeights.Normal, Margin = new Thickness(0, 2, 0, 2)
    };

    public static Button Btn(string text, Action onClick, bool primary = false, bool danger = false)
    {
        var b = new Button
        {
            Content = text, Margin = new Thickness(4), Padding = new Thickness(14, 8, 14, 8),
            FontSize = 14, Cursor = System.Windows.Input.Cursors.Hand,
            Background = danger ? Danger : primary ? Gold : Panel2,
            Foreground = primary ? Bg : Text,
            BorderBrush = primary ? Gold : Muted, BorderThickness = new Thickness(1),
            FontWeight = primary ? FontWeights.Bold : FontWeights.Normal
        };
        b.Click += (_, _) => onClick();
        return b;
    }

    public static Border Card(UIElement child) => new()
    {
        Background = Panel, CornerRadius = new CornerRadius(10), Padding = new Thickness(16),
        Margin = new Thickness(0, 6, 0, 6), Child = child,
        BorderBrush = Hex("#26365C"), BorderThickness = new Thickness(1)
    };

    public static StackPanel V(params UIElement[] children)
    {
        var p = new StackPanel { Orientation = Orientation.Vertical };
        foreach (var c in children) p.Children.Add(c);
        return p;
    }
    /// <summary>Horizontal row that wraps instead of clipping
    /// at high DPI or narrow widths.</summary>
    public static WrapPanel H(params UIElement[] children)
    {
        var p = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var c in children) p.Children.Add(c);
        return p;
    }

    /// <summary>Set while Windows is ending the session: no
    /// modal dialog may hold shutdown hostage.</summary>
    public static bool SuppressDialogs { get; set; }

    public static TextBox Input(string value = "", bool multiline = false,
        double width = 0, int maxLength = 0)
    {
        var t = new TextBox
        {
            Text = value, FontSize = 14, Background = Bg, Foreground = Text,
            BorderBrush = Muted, Padding = new Thickness(8), Margin = new Thickness(0, 2, 0, 8),
            AcceptsReturn = multiline, TextWrapping = multiline ? TextWrapping.Wrap : TextWrapping.NoWrap,
            TextAlignment = L.Ar ? TextAlignment.Right : TextAlignment.Left,
            MinHeight = multiline ? 70 : 0,
            // Same bounds the document loader enforces (DocumentBounds):
            // the UI cannot save a document that would not reload.
            MaxLength = maxLength > 0 ? maxLength : int.MaxValue,
        };
        if (width > 0) t.Width = width;
        return t;
    }

    public static PasswordBox Password() => new()
    {
        FontSize = 14, Background = Bg, Foreground = Text, BorderBrush = Muted,
        Padding = new Thickness(8), Margin = new Thickness(0, 2, 0, 8)
    };

    public static ComboBox Combo(IEnumerable<string> items, int selected = 0)
    {
        var c = new ComboBox { FontSize = 14, Margin = new Thickness(0, 2, 0, 8), Padding = new Thickness(8) };
        foreach (var i in items) c.Items.Add(i);
        if (c.Items.Count > 0) c.SelectedIndex = Math.Clamp(selected, 0, c.Items.Count - 1);
        return c;
    }

    public static CheckBox Check(string text, bool value)
    {
        // Wrapping label: a long Arabic consent text wraps
        // inside the window instead of clipping off its edge.
        var c = new CheckBox
        {
            Content = new TextBlock
            {
                Text = text, TextWrapping = TextWrapping.Wrap,
                TextAlignment = L.Ar ? TextAlignment.Right
                    : TextAlignment.Left,
            },
            IsChecked = value, Foreground = Text, FontSize = 14,
            Margin = new Thickness(0, 4, 0, 4),
            VerticalContentAlignment = VerticalAlignment.Top,
        };
        return c;
    }

    /// <summary>Closing the dialog with X (or Esc) is a decision
    /// too: it runs <paramref name="onDismiss"/>, or the go-back
    /// action when no separate dismissal is given, so a caller
    /// holding state for the answer is never left in a dead end.</summary>
    /// <summary>Working area of the owner's screen (not always
    /// the primary), in DIP, for responsive dialog sizing.</summary>
    public static Rect OwnerWorkArea(Window owner)
    {
        try
        {
            var handle = new System.Windows.Interop
                .WindowInteropHelper(owner).Handle;
            var screen = handle != IntPtr.Zero
                ? System.Windows.Forms.Screen.FromHandle(handle)
                : System.Windows.Forms.Screen.PrimaryScreen;
            if (screen is not null)
            {
                var screens = System.Windows.Forms.Screen
                    .AllScreens;
                var monitors = screens.Select(sc =>
                    new WindowGeometry.MonitorRect(
                        sc.Bounds.Left, sc.Bounds.Top,
                        sc.Bounds.Width, sc.Bounds.Height,
                        sc.WorkingArea.Left, sc.WorkingArea.Top,
                        sc.WorkingArea.Width,
                        sc.WorkingArea.Height,
                        Native.DpiScaleForRect(sc.Bounds),
                        sc.Primary)).ToList();
                var rects = WindowGeometry.DipWorkRects(monitors);
                int i = Math.Max(0,
                    Array.IndexOf(screens, screen));
                return new Rect(rects[i].Left, rects[i].Top,
                    rects[i].Width, rects[i].Height);
            }
        }
        catch { }
        return SystemParameters.WorkArea;
    }

    public static void Confirm(Window owner, string title, string body, Action onYes, Action? onNo = null, Action? onDismiss = null)
    {
        if (SuppressDialogs) { (onDismiss ?? onNo)?.Invoke(); return; }
        var work = OwnerWorkArea(owner);
        var w = new Window
        {
            Title = title,
            Width = WindowGeometry.FitSize(440, 240, work.Width, 32),
            MaxWidth = WindowGeometry.Available(work.Width, 32),
            MaxHeight = WindowGeometry.Available(work.Height, 32),
            SizeToContent = SizeToContent.Height, Owner = owner,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Bg,
            FlowDirection = L.Ar ? FlowDirection.RightToLeft : FlowDirection.LeftToRight
        };
        bool decided = false;
        var yes = Btn(L.T("نعم، متأكد", "Yes, I am sure"),
            () => { decided = true; w.Close(); onYes(); }, danger: true);
        var no = Btn(L.T("تراجع", "Go back"),
            () => { decided = true; w.Close(); onNo?.Invoke(); }, primary: true);
        // Safe default: Enter/Esc and initial focus all land
        // on Go back, never on the dangerous Yes.
        no.IsDefault = true;
        no.IsCancel = true;
        w.Loaded += (_, _) => no.Focus();
        w.Closed += (_, _) =>
        {
            if (!decided) (onDismiss ?? onNo)?.Invoke();
        };
        w.Content = new ScrollViewer
        {
            Content = V(T(title, 18, true), T(body), H(yes, no)),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
        ((ScrollViewer)w.Content).Padding = new Thickness(18);
        w.ShowDialog();
    }

    public static void Info(Window owner, string title, string body)
    {
        if (SuppressDialogs) return;
        var work = OwnerWorkArea(owner);
        var w = new Window
        {
            Title = title,
            Width = WindowGeometry.FitSize(520, 240, work.Width, 32),
            MaxWidth = WindowGeometry.Available(work.Width, 32),
            MaxHeight = WindowGeometry.Available(work.Height, 32),
            SizeToContent = SizeToContent.Height, Owner = owner,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Bg,
            FlowDirection = L.Ar ? FlowDirection.RightToLeft : FlowDirection.LeftToRight
        };
        var ok = Btn(L.T("فهمت", "Understood"), () => w.Close(), primary: true);
        ok.IsDefault = true;
        ok.IsCancel = true;
        w.Loaded += (_, _) => ok.Focus();
        var sv = new ScrollViewer
        {
            Content = V(T(title, 18, true), T(body), ok),
            Padding = new Thickness(18),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
        w.Content = sv;
        w.ShowDialog();
    }
}
