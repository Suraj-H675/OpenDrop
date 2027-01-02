namespace OpenDrop.Windows;

internal enum EnrollmentReport : uint { NeedsSetup = 1, Ready = 2, Busy = 3, Blocked = 4, Uncertain = 5 }
internal enum EnrollmentOperation { Status, Setup }

// UI-thread-only single operation ownership. Closing suppresses UI results but
// cannot release an outstanding synchronous native call until it actually drains.
internal sealed class EnrollmentSession
{
    private long _generation;
    private long? _operation;
    private EnrollmentOperation? _kind;
    private bool _statusStarted;
    private bool _setupStarted;
    private bool _active;
    internal bool Closed { get; private set; }
    internal bool Busy => _operation.HasValue;
    internal EnrollmentOperation? CurrentOperation => _kind;
    internal EnrollmentReport? Report { get; private set; }
    internal bool CanSetup => _active && !Closed && !Busy && !_setupStarted &&
        Report == EnrollmentReport.NeedsSetup;

    internal void SetActive(bool active) { _active = active && !Closed; }

    internal long? Begin(EnrollmentOperation operation)
    {
        if (Closed || Busy) return null;
        if (operation == EnrollmentOperation.Status)
        {
            if (_statusStarted) return null;
            _statusStarted = true;
        }
        else if (operation == EnrollmentOperation.Setup)
        {
            if (!CanSetup) return null;
            _setupStarted = true;
        }
        else return null;
        long ticket = ++_generation;
        _operation = ticket;
        _kind = operation;
        return ticket;
    }

    internal bool Complete(long ticket, EnrollmentReport report)
    {
        if (_operation != ticket) return false;
        var kind = _kind;
        _operation = null;
        _kind = null;
        if (Closed) return false;
        if (!System.Enum.IsDefined(report) ||
            (kind == EnrollmentOperation.Setup && report == EnrollmentReport.NeedsSetup))
            report = EnrollmentReport.Uncertain;
        Report = report;
        return true;
    }

    internal void Close()
    {
        Closed = true;
        _active = false;
        Report = null;
    }
}