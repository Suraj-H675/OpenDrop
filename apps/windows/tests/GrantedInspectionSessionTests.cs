using System;
using OpenDrop.Windows;
using Windows.Storage;

internal static class GrantedInspectionSessionTests
{
    private static readonly GrantedFileInspection.Result Witness = new("synthetic.bin", 42, "synthetic-digest");

    private static void Require(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException(description);
    }

    private static GrantedInspectionSession NewActive()
    {
        var session = new GrantedInspectionSession();
        session.SetActive(true);
        return session;
    }

    private static long Pick(GrantedInspectionSession session, StorageFile file, long now = 0)
    {
        long ticket = session.BeginPick() ?? throw new InvalidOperationException("picker not admitted");
        Require(session.CompletePick(ticket, file, now), "picker completion not admitted");
        return ticket;
    }

    internal static void Run(StorageFile file)
    {
        var session = NewActive();
        Pick(session, file);
        session.SetActive(false);
        Require(ReferenceEquals(session.Selection?.File, file), "focus loss must preserve exact selected grant");
        Require(!session.CanChoose && !session.CanInspect && session.BeginInspect(0) is null,
            "inactive window cannot start a new read");
        session.SetActive(true);
        var operation = session.BeginInspect(0) ?? throw new InvalidOperationException("retained selection not inspectable");
        Require(ReferenceEquals(operation.File, file), "must consume exact selected grant");
        session.SetActive(false);
        Require(!operation.Token.IsCancellationRequested, "ordinary focus loss must not cancel local inspection");
        Require(session.CompleteInspection(operation, Witness) == GrantedInspectionSession.Completion.Accepted,
            "local result may settle while inactive");
        Require(ReferenceEquals(session.Result, Witness), "inactive local result retained");
        session.SetActive(true);
        Require(session.CanCancel && ReferenceEquals(session.Result, Witness), "result remains on reactivation");
        session.Cancel();
        Require(session.Result is null && session.Selection is null && !session.CanCancel, "Cancel clears result and grant");

        session = NewActive();
        long pending = session.BeginPick()!.Value;
        session.SetActive(false);
        Require(session.CompletePick(pending, file, 10) && ReferenceEquals(session.Selection?.File, file),
            "picker completion during inactive handoff retains grant");
        Require(!session.Inspecting && session.BeginInspect(10) is null, "picker completion never starts reading");
        session.SetActive(true);
        Require(session.CanInspect, "explicit active inspection available");
        session.Cancel();
        Require(session.Selection is null, "Cancel clears selection");

        session = NewActive();
        long old = Pick(session, file, 100);
        long fresh = Pick(session, file, 200);
        Require(!session.CompletePick(old, file, 200), "old picker completion cannot replace current selection");
        Require(!session.ExpireSelection(old, 100 + GrantedInspectionSession.SelectionLifetime),
            "old expiry ticket cannot clear replacement");
        Require(!session.ExpireSelection(fresh, 200 + GrantedInspectionSession.SelectionLifetime - 1),
            "expiry is monotonic and not early");
        Require(session.ExpireSelection(fresh, 200 + GrantedInspectionSession.SelectionLifetime),
            "expiry clears exact current grant at boundary");
        Require(session.Selection is null && session.BeginInspect(200 + GrantedInspectionSession.SelectionLifetime) is null,
            "expired selection cannot inspect");
        Pick(session, file, 300);
        session.SetActive(false);
        session.SetActive(true);
        Require(session.BeginInspect(300 + GrantedInspectionSession.SelectionLifetime) is null,
            "focus changes do not extend deadline");

        session = NewActive();
        Pick(session, file);
        operation = session.BeginInspect(0)!;
        session.Cancel();
        Require(operation.Token.IsCancellationRequested && session.Inspecting && session.BeginPick() is null &&
            session.BeginInspect(0) is null, "cancel fences but retains busy until real drain");
        Require(session.CompleteInspection(operation, Witness) == GrantedInspectionSession.Completion.Canceled &&
            session.Result is null && session.CanChoose, "late canceled success discarded after drain");
        Pick(session, file);
        var next = session.BeginInspect(0)!;
        Require(session.CompleteInspection(operation, Witness) == GrantedInspectionSession.Completion.Stale &&
            session.Inspecting, "stale completion cannot release newer operation");
        Require(session.CompleteInspection(next, Witness) == GrantedInspectionSession.Completion.Accepted,
            "new exact operation accepted");
        Pick(session, file);
        Require(session.Result is null, "replacement clears prior result");
        session.Close();
        Require(session.Selection is null && session.Result is null && !session.CanChoose, "close clears selection");

        session = NewActive();
        pending = session.BeginPick()!.Value;
        session.Close();
        Require(!session.CompletePick(pending, file, 0) && session.Selection is null, "close discards late picker result");

        session = NewActive();
        Pick(session, file);
        operation = session.BeginInspect(0)!;
        session.Close();
        Require(operation.Token.IsCancellationRequested && session.CompleteInspection(operation, Witness) ==
            GrantedInspectionSession.Completion.Canceled && session.Result is null, "close discards late read result");
        Console.WriteLine("Inspection session: 6 lifecycle scenarios passed.");
    }
}
