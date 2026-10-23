using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace ADScope.Dialogs;

public static class MessageWindow
{
    public static void ShowAlert(Window owner, string title, string message) =>
        Show(owner, title, message, "OK", null);

    public static bool ShowConfirm(Window owner, string title, string message, string confirmText = "Confirm") =>
        Show(owner, title, message, confirmText, "Cancel");

    private static bool Show(Window owner, string title, string message, string confirmText, string? cancelText)
    {
        var dialog = new Window
        {
            Title = title,
            Owner = owner,
            Width = 480,
            SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ResizeMode = ResizeMode.NoResize,
            Background = Brush("#161B24"),
            Foreground = Brush("#E8EDF5"),
            FontFamily = new FontFamily("Segoe UI"),
            ShowInTaskbar = false
        };
        var root = new StackPanel { Margin = new Thickness(22) };
        root.Children.Add(new TextBlock
        {
            Text = title,
            FontSize = 18,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 10),
            TextWrapping = TextWrapping.Wrap
        });
        root.Children.Add(new TextBlock
        {
            Text = message,
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 20,
            Foreground = Brush("#D5DCEA")
        });
        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 18, 0, 0)
        };
        var confirmed = false;
        if (cancelText != null)
        {
            var cancel = MakeButton(cancelText, "#243044");
            cancel.Click += (_, _) => dialog.Close();
            buttons.Children.Add(cancel);
        }

        var ok = MakeButton(confirmText, cancelText == null ? "#4C8DFF" : "#6B3036");
        ok.Click += (_, _) =>
        {
            confirmed = true;
            dialog.Close();
        };
        ok.Margin = new Thickness(8, 0, 0, 0);
        ok.IsDefault = true;
        buttons.Children.Add(ok);
        root.Children.Add(buttons);
        dialog.Content = root;
        dialog.ShowDialog();
        return confirmed;
    }

    private static Button MakeButton(string text, string background) => new()
    {
        Content = text,
        Padding = new Thickness(16, 8, 16, 8),
        Background = Brush(background),
        Foreground = Brushes.White,
        BorderThickness = new Thickness(0),
        MinWidth = 88
    };

    private static SolidColorBrush Brush(string hex)
    {
        var color = (Color)ColorConverter.ConvertFromString(hex);
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }
}
