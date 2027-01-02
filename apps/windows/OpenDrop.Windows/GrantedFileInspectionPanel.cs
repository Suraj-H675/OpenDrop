using System;
using System.Diagnostics;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage;
using Windows.Storage.Pickers;

namespace OpenDrop.Windows;

// Normal launch only. Picker selection grants one file for an explicit local
// inspection; it is not a queued outgoing transfer or persisted permission.
internal sealed class GrantedFileInspectionPanel
{
    private readonly Window _window;
    private readonly Button _select = new() { Content = "Choose local file" };
    private readonly Button _inspect = new() { Content = "Inspect", IsEnabled = false };
    private readonly Button _cancel = new() { Content = "Cancel", IsEnabled = false };
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private readonly DispatcherQueueTimer _selectionExpiry;
    private readonly GrantedInspectionSession _session = new();
    private long? _timerTicket;

    internal GrantedFileInspectionPanel(Window window, StackPanel panel)
    {
        _window = window;
        panel.Children.Add(new TextBlock
        {
            Text = "Inspect one local NTFS file up to 64 MiB to view its size and SHA-256. " +
                   "No transfer is performed; the OS file provider may access its own storage.",
            TextWrapping = TextWrapping.Wrap
        });
        panel.Children.Add(_select);
        panel.Children.Add(_inspect);
        panel.Children.Add(_cancel);
        panel.Children.Add(_status);
        _selectionExpiry = window.DispatcherQueue.CreateTimer();
        _selectionExpiry.IsRepeating = false;
        _selectionExpiry.Tick += (_, _) =>
        {
            if (_timerTicket is long ticket && _session.ExpireSelection(ticket, Stopwatch.GetTimestamp()))
                _status.Text = "Selection expired. Choose the file again.";
            ArmSelectionExpiry();
            Refresh();
        };
        _select.Click += Choose;
        _inspect.Click += Inspect;
        _cancel.Click += (_, _) => Cancel();
        window.Activated += (_, args) =>
        {
            bool active = args.WindowActivationState != WindowActivationState.Deactivated;
            _session.SetActive(active);
            ArmSelectionExpiry();
            Refresh();
        };
        window.Closed += (_, _) =>
        {
            _selectionExpiry.Stop();
            _timerTicket = null;
            _session.Close();
        };
        Refresh();
    }

    private void Refresh()
    {
        if (_session.Closed) return;
        _select.IsEnabled = _session.CanChoose;
        _inspect.IsEnabled = _session.CanInspect;
        _cancel.IsEnabled = _session.CanCancel;
    }

    private void ArmSelectionExpiry()
    {
        _selectionExpiry.Stop();
        _timerTicket = null;
        if (_session.Selection is not { } selected) return;
        long now = Stopwatch.GetTimestamp();
        if (_session.ExpireSelection(selected.Ticket, now))
        {
            _status.Text = "Selection expired. Choose the file again.";
            return;
        }
        _timerTicket = selected.Ticket;
        _selectionExpiry.Interval = TimeSpan.FromSeconds(
            Math.Max(0.001, (double)(selected.Deadline - now) / Stopwatch.Frequency));
        _selectionExpiry.Start();
    }

    private void Cancel()
    {
        if (!_session.CanCancel) return;
        _session.Cancel();
        _status.Text = _session.Inspecting ? "Canceling inspection..." : "Selection or result cleared.";
        ArmSelectionExpiry();
        Refresh();
    }

    private async void Choose(object sender, RoutedEventArgs args)
    {
        if (_session.BeginPick() is not long ticket) return;
        _status.Text = "";
        ArmSelectionExpiry();
        Refresh();
        StorageFile? selected = null;
        bool failed = false;
        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add("*");
            WinRT.Interop.InitializeWithWindow.Initialize(picker,
                WinRT.Interop.WindowNative.GetWindowHandle(_window));
            selected = await picker.PickSingleFileAsync();
        }
        catch (Exception)
        {
            failed = true;
        }
        if (!_session.CompletePick(ticket, selected, Stopwatch.GetTimestamp())) return;
        _status.Text = _session.Selection is not null ? "One file selected. Select Inspect to read it." :
            failed ? "Unable to select a file." : "No file selected.";
        ArmSelectionExpiry();
        Refresh();
    }

    private async void Inspect(object sender, RoutedEventArgs args)
    {
        bool hadSelection = _session.Selection is not null;
        var operation = _session.BeginInspect(Stopwatch.GetTimestamp());
        if (operation is null)
        {
            if (hadSelection && _session.Selection is null)
                _status.Text = "Selection expired. Choose the file again.";
            ArmSelectionExpiry();
            Refresh();
            return;
        }
        _status.Text = "Inspecting...";
        ArmSelectionExpiry();
        Refresh();
        GrantedFileInspection.Result? result = null;
        try
        {
            result = await GrantedFileInspection.InspectAsync(operation.File, operation.Token);
        }
        catch (Exception)
        {
            // No raw paths/errors are shown.
        }
        finally
        {
            var completion = _session.CompleteInspection(operation, result);
            if (!_session.Closed && completion != GrantedInspectionSession.Completion.Stale)
            {
                _status.Text = completion == GrantedInspectionSession.Completion.Canceled ? "Inspection canceled." :
                    _session.Result is { } verified ?
                        $"{verified.Name}\n{verified.Bytes} bytes\nSHA-256: {verified.Sha256}\nInspected only. Not transferred." :
                        "Unable to safely inspect this file. Choose another local NTFS file.";
                Refresh();
            }
        }
    }
}
