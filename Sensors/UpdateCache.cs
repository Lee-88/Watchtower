using System.Globalization;
using System.Runtime.InteropServices;

namespace Watchtower;

internal record UpdateReport(string State, string Detail, List<string> Titles);

internal static class UpdateCache
{
    const int TitleLimit = 50;
    const string Criteria = "IsInstalled=0 and IsHidden=0 and Type='Software'";
    static int busy;

    public static UpdateReport Read()
    {
        if (Interlocked.Exchange(ref busy, 1) != 0)
            return new("unknown", "A local update check is already running.", []);
        try
        {
            return ReadWith(() => Create("Microsoft.Update.Session"), LastAutomaticCheck());
        }
        finally { Volatile.Write(ref busy, 0); }
    }

    // Every COM object acquired here belongs to this call. Release in reverse order
    // on the calling worker thread, including when a Windows service is unavailable.
    internal static UpdateReport ReadWith(Func<object> createSession, DateTime? checkedUtc)
    {
        dynamic? session = null, searcher = null, result = null, updates = null;
        try
        {
            session = createSession();
            searcher = session.CreateUpdateSearcher();
            searcher.Online = false;
            searcher.CanAutomaticallyUpgradeService = false;
            if ((bool)searcher.Online || (bool)searcher.CanAutomaticallyUpgradeService)
                return new("unknown", "Windows could not confirm offline mode. No search was made.", []);

            result = searcher.Search(Criteria);
            // WUA OperationResultCode.orcSucceeded only. A partial result isn't an all-clear.
            if ((int)result.ResultCode != 2)
                return new("unknown", "The local update check was incomplete. Check Windows Update in Settings.", []);

            updates = result.Updates;
            int count = updates.Count;
            if (count < 0) throw new InvalidDataException();
            List<string> titles = [];
            for (int i = 0; i < Math.Min(count, TitleLimit); i++)
            {
                dynamic? update = null;
                try
                {
                    update = updates[i];
                    titles.Add(CleanTitle((string?)update.Title));
                }
                finally { Release((object?)update); }
            }
            var summary = count switch
            {
                0 => "No pending software updates in the local cache.",
                1 => "One software update is listed locally. It may be optional.",
                _ => $"{count} software updates are listed locally. Some may be optional."
            };
            if (count > TitleLimit) summary += $" Showing the first {TitleLimit}.";
            if (checkedUtc is DateTime utc && utc.Year >= 2000 && utc <= DateTime.UtcNow.AddMinutes(5))
                summary += FormattableString.Invariant($" Last successful automatic check was {utc:yyyy-MM-dd HH:mm} UTC.");
            return new(count == 0 ? "ok" : "review",
                summary + " Cached results may be out of date. Confirm in Settings under Windows Update.", titles);
        }
        catch (Exception e)
        {
            return new("unknown", $"Cannot read the local update cache (0x{e.HResult:X8}). Check Windows Update in Settings.", []);
        }
        finally
        {
            Release((object?)updates);
            Release((object?)result);
            Release((object?)searcher);
            Release((object?)session);
        }
    }

    static string CleanTitle(string? title)
    {
        if (string.IsNullOrWhiteSpace(title)) return "Untitled software update";
        var clean = new string(title.Take(256).Select(c =>
            char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format ? ' ' : c).ToArray()).Trim();
        if (clean.Length > 0 && char.IsHighSurrogate(clean[^1])) clean = clean[..^1];
        if (clean.Length == 0) return "Untitled software update";
        return title.Length > 256 ? clean + "…" : clean;
    }

    // This date is for Automatic Updates only. Manual checks may be newer.
    static DateTime? LastAutomaticCheck()
    {
        dynamic? automatic = null, results = null;
        try
        {
            automatic = Create("Microsoft.Update.AutoUpdate");
            results = automatic.Results;
            return results.LastSearchSuccessDate is DateTime value
                ? DateTime.SpecifyKind(value, DateTimeKind.Utc) : null;
        }
        catch { return null; }
        finally
        {
            Release((object?)results);
            Release((object?)automatic);
        }
    }

    static object Create(string id) => Activator.CreateInstance(Type.GetTypeFromProgID(id, true)!)!;

    static void Release(object? value)
    {
        if (value != null && Marshal.IsComObject(value)) Marshal.ReleaseComObject(value);
    }
}
