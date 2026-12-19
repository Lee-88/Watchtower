namespace Watchtower;

public static class AuditEvidenceTests
{
    private static void Require(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }

    public static void Run()
    {
        var cases = new Dictionary<string, string>
        {
            ["%%8448"] = "Success auditing removed",
            ["%%8449"] = "Success auditing added",
            ["%%8450"] = "Failure auditing removed",
            ["%%8451"] = "Failure auditing added",
            ["%%8448, %%8450"] = "Success and failure auditing removed",
            [" %%8451,%%8449 "] = "Success and failure auditing added",
            ["%%8450, %%8449"] = "Success auditing added, failure auditing removed",
            ["%%8451, %%8448"] = "Failure auditing added, success auditing removed"
        };
        foreach (var (codes, expected) in cases)
            Require(AuditEvidence.Describe(codes) == expected, "Interpret 4719 change flags " + codes);

        string unknown = AuditEvidence.Describe(null);
        foreach (string code in new[] { "", "%%84480", "%%8451,%%8450", "%%8449,", "%%8449,%%8449",
            "%%8449, %%8448", "%%8449,with-user-details", new string('a', 65) })
            Require(AuditEvidence.Describe(code) == unknown, "No partial assertions or raw provider text");

        List<AuditChange> changes = [];
        Guid Category(string prefix) => new(prefix + "-69ae-11d9-bed3-505054503030");
        var logon = Category("0cce9215");
        AuditEvidence.Record(changes, new Guid("0cce9215-69ae-11d9-bed3-505054503031"), 10, "%%8448");
        Require(changes.Count == 0, "Use the entire 4719 subcategory GUID");
        AuditEvidence.Record(changes, logon, 2, "%%8451");
        AuditEvidence.Record(changes, logon, 3, "%%8448");
        AuditEvidence.Record(changes, logon, 1, "%%8449");
        Require(changes.Single() == new AuditChange("logon", 3, "Success auditing removed"),
            "Return only the latest change to a subcategory");
        AuditEvidence.Record(changes, Category("0cce9224"), 1, "%%8449, %%8451");
        AuditEvidence.Record(changes, Category("0cce9244"), 2, "%%8451");
        AuditEvidence.Record(changes, Category("0cce921d"), 3, "%%8449");
        Require(changes.Select(c => c.Key).SequenceEqual(["logon", "share", "detailedShare", "file"]),
            "Keep share and file subcategories separate");

        var local = AuditEvidence.Read();
        Require(local.State is "ok" or "limited" or "error" && local.CheckedAt > 0, "Report log query status");
        Require(local.Changes.Count <= 4 && local.Observations.Count <= 5, "Bound evidence");
        Require(local.Observations.All(o => o.EventId is 4624 or 4625 or 5140 or 5145 or 4663),
            "Only report supported observations");
        Console.WriteLine($"Security history check · {local.State} · {local.Changes.Count} changes · {local.Observations.Count} event types");
    }
}
