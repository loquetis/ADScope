using System.Windows;
using System.Windows.Media;
using ADScope.Core.Security;

namespace ADScope.Dialogs;

public partial class ResetPasswordWindow : Window
{
    public ResetPasswordWindow(string displayName)
    {
        InitializeComponent();
        Heading.Text = "Reset password for " + displayName;
        Generate_Click(this, new RoutedEventArgs());
    }

    public string? Password { get; private set; }
    public bool MustChange { get; private set; }

    private void Generate_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(LengthBox.Text.Trim(), out var length))
            length = 20;
        length = Math.Clamp(length, 8, 128);
        LengthBox.Text = length.ToString();
        PasswordBox.Text = PasswordGenerator.Generate(new PasswordOptions(length));
    }

    private void PasswordBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        var result = PasswordStrengthMeter.Evaluate(PasswordBox.Text);
        StrengthBar.Value = result.Score;
        StrengthLabel.Text = result.Label;
        StrengthLabel.Foreground = result.Label switch
        {
            "Strong" => Freeze("#3DDC97"),
            "Good" => Freeze("#8FCBFF"),
            "Fair" => Freeze("#E8B15A"),
            _ => Freeze("#E15B64")
        };
        SuggestionText.Text = result.Suggestions.Count == 0 ? "" : string.Join(" ", result.Suggestions);
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrEmpty(PasswordBox.Text))
            Clipboard.SetText(PasswordBox.Text);
    }

    private void Reset_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(PasswordBox.Text) || PasswordBox.Text.Length < 8)
        {
            SuggestionText.Text = "Use at least 8 characters.";
            return;
        }

        Password = PasswordBox.Text;
        MustChange = MustChangeBox.IsChecked == true;
        PasswordBox.Text = "";
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        PasswordBox.Text = "";
        DialogResult = false;
    }

    private static SolidColorBrush Freeze(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}
