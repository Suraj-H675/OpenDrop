using System;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Text;

namespace OpenDrop.Windows;

// Ordinary launch only. Setup creates a protected device identity after one
// explicit click; it never discovers peers, sends files, or activates ShareTarget.
internal sealed class EnrollmentPanel
{
    private readonly Window _window;
    private readonly EnrollmentSession _session = new();
    private readonly TextBlock _heading = new() { FontSize = 22, FontWeight = FontWeights.SemiBold };
    private readonly TextBlock _description = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button _continue = new() { Content = "Continue", Visibility = Visibility.Collapsed };
    private readonly ProgressRing _progress = new() { Width = 24, Height = 24 };
    private bool _closeRequested;

    internal EnrollmentPanel(Window window, StackPanel panel)
    {
        _window = window;
        panel.Children.Add(new TextBlock { Text = "OpenDrop", FontSize = 30, FontWeight = FontWeights.SemiBold });
        var card = new StackPanel { Spacing = 10, Padding = new Thickness(16) };
        card.Children.Add(_heading);
        card.Children.Add(_description);
        card.Children.Add(_progress);
        card.Children.Add(_continue);
        panel.Children.Add(new Border { Child = card, CornerRadius = new CornerRadius(12) });
        _continue.Click += (_, _) => _ = RunAsync(EnrollmentOperation.Setup);
        window.Activated += (_, args) =>
        {
            _session.SetActive(args.WindowActivationState != WindowActivationState.Deactivated);
            Refresh();
        };
        window.AppWindow.Closing += (_, args) =>
        {
            // A synchronous native operation isn't cancellable. Keep this window
            // alive to drain, discard its result, then close normally.
            if (_session.Busy)
            {
                args.Cancel = true;
                _closeRequested = true;
                _session.Close();
                Refresh();
            }
            else _session.Close();
        };
        window.Closed += (_, _) => _session.Close();
        Refresh();
        _ = RunAsync(EnrollmentOperation.Status);
    }

    private async Task RunAsync(EnrollmentOperation operation)
    {
        if (_session.Begin(operation) is not long ticket) return;
        Refresh();
        EnrollmentReport report;
        try { report = await Task.Run(() => EnrollmentNativeBridge.Run(operation)); }
        catch { report = EnrollmentReport.Uncertain; }
        bool accepted = _session.Complete(ticket, report);
        if (_closeRequested && !_session.Busy)
        {
            _window.Close();
            return;
        }
        if (accepted) Refresh();
    }

    private void Refresh()
    {
        _continue.Visibility = _session.Report == EnrollmentReport.NeedsSetup && !_session.Busy
            ? Visibility.Visible : Visibility.Collapsed;
        _continue.IsEnabled = _session.CanSetup;
        _progress.IsActive = _session.Busy;
        _progress.Visibility = _session.Busy ? Visibility.Visible : Visibility.Collapsed;
        if (_closeRequested)
        {
            _heading.Text = "Finishing safely";
            _description.Text = "OpenDrop will close when this operation finishes.";
            return;
        }
        if (_session.Busy || _session.Report is null)
        {
            bool setup = _session.CurrentOperation == EnrollmentOperation.Setup;
            _heading.Text = setup ? "Setting up this device" : "Getting ready";
            _description.Text = setup ? "Creating a protected device identity. No files are being shared."
                : "Checking this device.";
            return;
        }
        switch (_session.Report)
        {
            case EnrollmentReport.NeedsSetup:
                _heading.Text = "Set up this device";
                _description.Text = "Create a protected identity for this Windows device. Continuing does not share any files.";
                break;
            case EnrollmentReport.Ready:
                _heading.Text = "This device is ready";
                _description.Text = "Your device identity is set up. Nearby transfers are not available yet.";
                break;
            case EnrollmentReport.Busy:
                _heading.Text = "OpenDrop is busy";
                _description.Text = "Close other OpenDrop windows and reopen when ready.";
                break;
            case EnrollmentReport.Uncertain:
                _heading.Text = "Setup needs attention";
                _description.Text = "OpenDrop could not confirm the result. No transfer was started. Do not repeat setup until the state is checked.";
                break;
            default:
                _heading.Text = "Setup unavailable";
                _description.Text = "OpenDrop could not safely use this device identity. No transfer was started.";
                break;
        }
    }
}