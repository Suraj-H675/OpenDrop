using System;
using System.Diagnostics;
using System.Threading;
using Windows.Storage;

namespace OpenDrop.Windows;

// UI-thread-owned ephemeral inspection state. A selected StorageFile is the
// grant; neither its name nor hash is a capability for a subsequent transfer.
internal sealed class GrantedInspectionSession
{
    internal static readonly long SelectionLifetime = 120 * Stopwatch.Frequency;
    internal sealed record SelectedFile(long Ticket, StorageFile File, long Deadline);
    internal sealed class Operation
    {
        internal StorageFile File { get; }
        private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(30));
        internal CancellationToken Token => _stop.Token;
        internal Operation(StorageFile file) => File = file;
        internal void Cancel() => _stop.Cancel();
        internal void Drain() => _stop.Dispose();
    }

    internal enum Completion { Accepted, Canceled, Stale }
    private long _nextTicket;
    private long? _picking;
    private Operation? _operation;
    internal bool Active { get; private set; }
    internal bool Closed { get; private set; }
    internal SelectedFile? Selection { get; private set; }
    internal GrantedFileInspection.Result? Result { get; private set; }
    internal bool Inspecting => _operation is not null;
    internal bool CanChoose => !Closed && Active && _picking is null && !Inspecting;
    internal bool CanInspect => CanChoose && Selection is not null;
    internal bool CanCancel => !Closed && Active && (Selection is not null || Inspecting || Result is not null);

    internal void SetActive(bool active)
    {
        if (Closed) return;
        Active = active;
    }

    internal long? BeginPick()
    {
        if (!CanChoose) return null;
        Invalidate();
        return _picking = ++_nextTicket;
    }

    internal bool CompletePick(long ticket, StorageFile? file, long now)
    {
        if (Closed || _picking != ticket) return false;
        _picking = null;
        if (file is not null)
            Selection = new SelectedFile(ticket, file, checked(now + SelectionLifetime));
        return true;
    }

    internal bool ExpireSelection(long ticket, long now)
    {
        if (Selection is not { } selected || selected.Ticket != ticket || now < selected.Deadline)
            return false;
        Selection = null;
        return true;
    }

    internal Operation? BeginInspect(long now)
    {
        if (!CanInspect || Selection is not { } selected) return null;
        if (ExpireSelection(selected.Ticket, now)) return null;
        Selection = null;
        Result = null;
        return _operation = new Operation(selected.File);
    }

    // Only call after the actual worker and pending COM/I/O have drained.
    // Cancellation does not release this ownership or permit another read.
    internal Completion CompleteInspection(Operation operation, GrantedFileInspection.Result? result)
    {
        if (!ReferenceEquals(_operation, operation)) return Completion.Stale;
        bool canceled = Closed || operation.Token.IsCancellationRequested;
        _operation = null;
        operation.Drain();
        if (canceled) return Completion.Canceled;
        Result = result;
        return Completion.Accepted;
    }

    internal void Cancel()
    {
        if (CanCancel) Invalidate();
    }

    private void Invalidate()
    {
        Selection = null;
        Result = null;
        _operation?.Cancel();
    }

    internal void Close()
    {
        if (Closed) return;
        Closed = true;
        Active = false;
        _picking = null;
        Invalidate();
    }
}
