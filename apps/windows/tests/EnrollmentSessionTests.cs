using System;
using OpenDrop.Windows;

internal static class EnrollmentSessionTests
{
    private static void Require(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException(description);
    }

    internal static void Run()
    {
        var s = new EnrollmentSession();
        Require(s.Begin(EnrollmentOperation.Setup) is null, "setup before status must be refused");
        long status = s.Begin(EnrollmentOperation.Status)!.Value;
        Require(s.Busy && s.Begin(EnrollmentOperation.Status) is null && s.Begin(EnrollmentOperation.Setup) is null,
            "status holds sole operation until drain");
        Require(s.Complete(status, EnrollmentReport.NeedsSetup), "initial status accepted");
        Require(!s.CanSetup && s.Begin(EnrollmentOperation.Setup) is null, "inactive setup must be refused");
        s.SetActive(true);
        Require(s.CanSetup, "active explicit setup available");
        long setup = s.Begin(EnrollmentOperation.Setup)!.Value;
        s.SetActive(false);
        Require(s.Busy && s.Begin(EnrollmentOperation.Setup) is null, "deactivated setup remains busy until actual drain");
        Require(!s.Complete(status, EnrollmentReport.Ready) && s.Busy, "stale result cannot release current operation");
        Require(s.Complete(setup, EnrollmentReport.Ready) && !s.Busy, "completed operation reflects truthful result");
        s.SetActive(true);
        Require(s.Report == EnrollmentReport.Ready && !s.CanSetup && s.Begin(EnrollmentOperation.Status) is null,
            "ready cannot create or re-run status automatically");

        s = new EnrollmentSession();
        s.SetActive(true);
        status = s.Begin(EnrollmentOperation.Status)!.Value;
        Require(s.Complete(status, EnrollmentReport.NeedsSetup), "setup prerequisite");
        setup = s.Begin(EnrollmentOperation.Setup)!.Value;
        s.Close();
        Require(s.Busy && !s.CanSetup, "closed window must retain in-flight ownership until drain");
        Require(!s.Complete(setup, EnrollmentReport.Ready) && !s.Busy && s.Report is null,
            "closed window suppresses late success without losing drain");

        s = new EnrollmentSession();
        s.SetActive(true);
        status = s.Begin(EnrollmentOperation.Status)!.Value;
        Require(s.Complete(status, EnrollmentReport.NeedsSetup), "setup prerequisite");
        setup = s.Begin(EnrollmentOperation.Setup)!.Value;
        Require(s.Complete(setup, EnrollmentReport.Uncertain) && !s.CanSetup
            && s.Begin(EnrollmentOperation.Setup) is null && s.Begin(EnrollmentOperation.Status) is null,
            "uncertain result cannot reattempt setup");
        s = new EnrollmentSession();
        s.SetActive(true);
        Require(s.Begin((EnrollmentOperation)99) is null && !s.Busy, "unknown operation refuses");
        status = s.Begin(EnrollmentOperation.Status)!.Value;
        Require(s.Complete(status, (EnrollmentReport)99) && s.Report == EnrollmentReport.Uncertain
            && !s.CanSetup, "unknown result is uncertain, not setup");
        s = new EnrollmentSession();
        s.SetActive(true);
        status = s.Begin(EnrollmentOperation.Status)!.Value;
        Require(s.Complete(status, EnrollmentReport.NeedsSetup), "setup prerequisite");
        setup = s.Begin(EnrollmentOperation.Setup)!.Value;
        Require(s.Complete(setup, EnrollmentReport.NeedsSetup) && s.Report == EnrollmentReport.Uncertain
            && !s.CanSetup && s.Begin(EnrollmentOperation.Setup) is null,
            "unexpected setup result must consume the one-shot consent");
        Console.WriteLine("PASS enrollment UI ownership/focus/drain/stale/close/uncertainty");
    }
}