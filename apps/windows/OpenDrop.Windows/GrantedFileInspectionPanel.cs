using System;
using System.Threading;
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
    private StorageFile? _selected;
    private CancellationTokenSource? _inspection;
    private bool _active, _picking, _closed;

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
        _selectionExpiry.Interval = TimeSpan.FromMinutes(2);
        _selectionExpiry.IsRepeating = false;
        _selectionExpiry.Tick += (_, _) => ClearSelection("Selection expired. Choose the file again.");
        _select.Click += Choose;
        _inspect.Click += Inspect;
        _cancel.Click += (_, _) => Cancel();
        window.Activated += (_, args) =>
        {
            _active = args.WindowActivationState != WindowActivationState.Deactivated;
            if (!_active && !_picking)
            {
                Cancel();
                _status.Text = "Inspection is not retained when the window loses focus.";
            }
            Refresh();
        };
        window.Closed += (_, _) =>
        {
            _closed = true;
            _selectionExpiry.Stop();
            _selected = null;
            _inspection?.Cancel();
        };
        Refresh();
    }

    private void Refresh()
    {
        if (_closed) return;
        bool idle = !_picking && _inspection is null;
        _select.IsEnabled = _active && idle;
        _inspect.IsEnabled = _active && idle && _selected is not null;
        _cancel.IsEnabled = _active && (_selected is not null || _inspection is not null);
    }

    private void ClearSelection(string status)
    {
        _selectionExpiry.Stop();
        _selected = null;
        if (!_closed) _status.Text = status;
        Refresh();
    }

    private void Cancel()
    {
        _inspection?.Cancel();
        ClearSelection(_inspection is null ? "Selection cleared." : "Canceling inspection...");
    }

    private async void Choose(object sender, RoutedEventArgs args)
    {
        if (_closed || !_active || _picking || _inspection is not null) return;
        ClearSelection("");
        _picking = true;
        Refresh();
        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add("*");
            WinRT.Interop.InitializeWithWindow.Initialize(picker,
                WinRT.Interop.WindowNative.GetWindowHandle(_window));
            var selected = await picker.PickSingleFileAsync();
            if (_closed) return;
            if (!_active)
            {
                _status.Text = "The window is inactive. Choose the file again when it has focus.";
                return;
            }
            if (selected is null)
            {
                _status.Text = "No file selected.";
                return;
            }
            _selected = selected;
            _selectionExpiry.Start();
            _status.Text = "One file selected. Select Inspect to read it.";
        }
        catch (Exception)
        {
            if (!_closed) ClearSelection("Unable to select a file.");
        }
        finally
        {
            _picking = false;
            Refresh();
        }
    }

    private async void Inspect(object sender, RoutedEventArgs args)
    {
        if (_closed || !_active || _picking || _inspection is not null || _selected is not StorageFile selected) return;
        ClearSelection("Inspecting...");
        using var operation = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        _inspection = operation;
        Refresh();
        try
        {
            var result = await GrantedFileInspection.InspectAsync(selected, operation.Token);
            if (!_closed && _active && !operation.IsCancellationRequested)
                _status.Text = $"{result.Name}\n{result.Bytes} bytes\nSHA-256: {result.Sha256}\nInspected only. Not transferred.";
            else if (!_closed && _active)
                _status.Text = "Inspection canceled.";
        }
        catch (OperationCanceledException)
        {
            if (!_closed && _active) _status.Text = "Inspection canceled.";
        }
        catch (Exception)
        {
            if (!_closed && _active)
                _status.Text = operation.IsCancellationRequested ? "Inspection canceled." :
                    "Unable to safely inspect this file. Choose another local NTFS file.";
        }
        finally
        {
            // Even timeout/cancel waits for the broker and all pending reads
            // to drain before permitting another picker/inspection.
            _inspection = null;
            Refresh();
        }
    }
}
