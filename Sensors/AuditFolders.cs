namespace Watchtower;

/// <summary>Metadata-only change notifications. Read access is a separate Windows audit source.</summary>
internal sealed class AuditFolders(SensorContext context) : IDisposable
{
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _writes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _removed = new(StringComparer.OrdinalIgnoreCase);
    private long _nextAlert;
    private string? _fault;
    private string[] _selected = [];

    internal static bool InScope(SensorContext context, string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) return false;
        try
        {
            var full = Path.GetFullPath(path);
            return !Under(full, context.DataDirectory) && context.Folders.Any(root => Under(full, root));
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException)
        {
            return false;
        }
    }

    // Compare the separator too, so C:\Data never includes C:\Database.
    private static bool Under(string path, string root)
    {
        if (string.IsNullOrWhiteSpace(root)) return false;
        var folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        return path.Equals(folder, StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith(Path.EndsInDirectorySeparator(folder) ? folder : folder + Path.DirectorySeparatorChar,
                   StringComparison.OrdinalIgnoreCase);
    }

    public Health Poll()
    {
        const string label = "Folder changes";
        var roots = context.Folders.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        string? gap = Interlocked.Exchange(ref _fault, null);
        if (gap != null)
        {
            context.Report(new("Files", "notice", "Folder monitoring gap", gap + " · Some changes may be missing."));
        }
        if (gap != null || !_selected.SequenceEqual(roots, StringComparer.OrdinalIgnoreCase)) Reset();
        _selected = roots;
        foreach (string folder in _watchers.Keys.ToArray())
        {
            if (roots.Contains(folder, StringComparer.OrdinalIgnoreCase) && Directory.Exists(folder) &&
                _watchers[folder].EnableRaisingEvents) continue;
            _watchers.Remove(folder, out var stopped);
            stopped?.Dispose();
        }
        if (roots.Length == 0) return new(label, "off", "Select local folders to monitor.");

        List<string> unavailable = [];
        foreach (string folder in roots.OrderBy(x => x.Length))
        {
            FileSystemWatcher? watcher = null;
            try
            {
                if (!Path.IsPathFullyQualified(folder) || Path.GetFullPath(folder).StartsWith(@"\\", StringComparison.Ordinal) ||
                    new DriveInfo(folder).DriveType == DriveType.Network ||
                    Under(Path.GetFullPath(folder), context.DataDirectory) || !Directory.Exists(folder))
                {
                    unavailable.Add(folder);
                    continue;
                }
                if (_watchers.Keys.Any(parent => Under(Path.GetFullPath(folder), parent))) continue;
                watcher = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite,
                    InternalBufferSize = 64 * 1024
                };
                watcher.Created += OnChange;
                watcher.Deleted += OnChange;
                watcher.Changed += OnChange;
                watcher.Renamed += OnChange;
                watcher.Error += (_, args) => _fault = args.GetException().GetType().Name;
                watcher.EnableRaisingEvents = true;
                _watchers.Add(folder, watcher);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
                                        or System.ComponentModel.Win32Exception or NotSupportedException)
            {
                watcher?.Dispose();
                unavailable.Add($"{folder} ({ex.GetType().Name})");
            }
        }
        if (unavailable.Count > 0)
            return new(label, "limited", $"Unavailable or excluded · {string.Join(", ", unavailable)}");
        if (gap != null) return new(label, "limited", $"Restarted after {gap}. Some changes may be missing.");
        return new(label, "ok", $"{roots.Length} selected · create, change, rename, delete · excludes app data.");
    }

    private void OnChange(object sender, FileSystemEventArgs e)
    {
        try
        {
            string full = e.FullPath;
            if (!InScope(context, full)) return;
            var rename = e as RenamedEventArgs;
            var old = rename != null && InScope(context, rename.OldFullPath) ? rename.OldFullPath : null;
            var path = AuditRules.Clean(full, 1024);
            bool alert = false;
            lock (_writes)
            {
                long now = Environment.TickCount64;
                if (e.ChangeType == WatcherChangeTypes.Changed)
                {
                    if (_writes.TryGetValue(full, out var prior) && now - prior < 750) return;
                    if (_writes.Count >= 2048) _writes.Clear();
                    _writes[full] = now;
                }
                if (old != null || e.ChangeType == WatcherChangeTypes.Deleted)
                    alert = DocumentBurst(old ?? full, now);
            }

            if (alert)
                context.Report(new("Files", "high", "Rapid document renames or deletions",
                    "At least 30 distinct document paths in 15 seconds. Check for a bulk move, sync job or unexpected changes.",
                    Path: path));
            context.Report(new("Files", "info", $"File system · {e.ChangeType}",
                old == null ? path : $"{AuditRules.Clean(old, 1024)} → {path}", Path: path));
        }
        catch (Exception ex)
        {
            // Never propagate an unhandled exception from a FileSystemWatcher callback.
            _fault = ex.GetType().Name;
        }
    }

    internal bool DocumentBurst(string path, long now)
    {
        if (now < _nextAlert || Path.GetExtension(path).ToLowerInvariant() is not
            (".doc" or ".docx" or ".xls" or ".xlsx" or ".ppt" or ".pptx" or ".pdf" or ".odt" or ".ods" or ".rtf" or ".txt"))
            return false;
        foreach (var item in _removed)
            if (now - item.Value > 15000) _removed.Remove(item.Key);
        _removed[path] = now;
        if (_removed.Count < 30) return false;
        _removed.Clear();
        _nextAlert = now + 300000;
        return true;
    }

    private void Reset()
    {
        foreach (var watcher in _watchers.Values) watcher.Dispose();
        _watchers.Clear();
    }

    public void Dispose() => Reset();
}
