using Microsoft.Data.Sqlite;

namespace Watchtower;

public record Sample(long At, double Seconds, long Rx, long Tx, int Connections, int Browsers,
    long? WebRx, long? WebTx, int? Keys, long? PacketsIn = null, long? PacketsOut = null,
    long? WindowStart = null, long? WindowEnd = null);
public record Entry(long Id, long At, string Source, string Severity, string Title, string Detail, string? Ip, string? Process, string? Path, bool Reviewed);
public record Query(string View, long Start = 0, long End = 0, string Text = "", string Level = "", int Offset = 0);
public record Stats(int Alerts, int Critical, long SizeBytes, long? Oldest, long? FirstTransfer);
public record Batch(List<Entry> Entries, Stats Stats);
internal sealed record SampleGap(long Before,long After);
internal sealed record RecordingContinuity(long CheckedAt,long? First,long? Last,int Count,List<SampleGap> Latest);
public record FlowEntry(long Id, long At, string Protocol, string Direction, int Pid, string Process, string LocalIp, int LocalPort, string RemoteIp, int RemotePort, long Bytes, long Count);

/// One writer. Indexes keep ordinary live reads independent of the amount of stored history.
public sealed class History : IDisposable
{
    readonly SqliteConnection db;
    readonly SqliteConnection reader;
    readonly object gate = new();
    readonly object readGate = new();
    readonly long pageLimit;
    readonly string file;
    long nextTrim;
    Stats stats = new(0, 0, 0, null, null);
    public History(string directory) : this(directory, 131072) { }
    // An already running release owns the writer. The companion must not change
    // schema, pragmas on disk, retention or review flags while that lease is held.
    internal static History Observe(string directory) => new(directory,true);
    private History(string directory,bool readOnly)
    {
        file=Path.Combine(directory,"activity.sqlite");
        db=ReadOnly(file);
        try { reader=ReadOnly(file); }
        catch { db.Dispose();throw; }
    }
    static SqliteConnection ReadOnly(string file)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder {
            DataSource=file, Mode=SqliteOpenMode.ReadOnly, Pooling=false, DefaultTimeout=3
        }.ToString());
        try
        {
            connection.Open();
            using var c=Build(connection,"PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA cache_size=-1024;");
            c.ExecuteNonQuery();
            return connection;
        }
        catch { connection.Dispose();throw; }
    }
    internal (Stats Stats,long? LastWrite) ObserveStats()
    {
        lock(gate)
        {
            RefreshStats();
            return (stats,Number("SELECT max(at) FROM samples"));
        }
    }
    internal History(string directory, int maxPages)
    {
        Directory.CreateDirectory(directory);
        file = Path.Combine(directory, "activity.sqlite");
        db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = file, Pooling = false }.ToString());
        db.Open();
        pageLimit = Number($"PRAGMA max_page_count={Math.Clamp(maxPages, 256, 131072)}")!.Value;
        Exec("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA secure_delete=ON;
            PRAGMA trusted_schema=OFF;
            PRAGMA journal_size_limit=8388608;
            PRAGMA wal_autocheckpoint=512;
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, source TEXT, severity TEXT,
                title TEXT, detail TEXT, ip TEXT, process TEXT, path TEXT, reviewed INTEGER DEFAULT 0, stamp TEXT);
            CREATE INDEX IF NOT EXISTS events_time ON events(at DESC,id DESC);
            CREATE INDEX IF NOT EXISTS events_category ON events(source,at DESC,id DESC);
            CREATE INDEX IF NOT EXISTS events_dedup ON events(stamp,at) WHERE stamp IS NOT NULL;
            CREATE INDEX IF NOT EXISTS events_alerts ON events(at DESC,id DESC) WHERE severity IN ('high','critical');
            CREATE TABLE IF NOT EXISTS flows(
                id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, protocol TEXT, direction TEXT,
                pid INTEGER, process TEXT, localip TEXT, localport INTEGER, remoteip TEXT, remoteport INTEGER, bytes INTEGER, n INTEGER);
            CREATE INDEX IF NOT EXISTS flows_time ON flows(at DESC,id DESC);
            CREATE TABLE IF NOT EXISTS samples(
                at INTEGER PRIMARY KEY, seconds REAL, rx INTEGER, tx INTEGER, connections INTEGER, browsers INTEGER,
                webrx INTEGER, webtx INTEGER, keys INTEGER, pin INTEGER, pout INTEGER);
            CREATE TABLE IF NOT EXISTS minutes(
                at INTEGER PRIMARY KEY, seconds REAL, rx INTEGER, tx INTEGER, connections INTEGER, browsers INTEGER,
                webrx INTEGER, webtx INTEGER, keys INTEGER, n INTEGER, pin INTEGER, pout INTEGER);
            """);
        if (Number("SELECT count(*) FROM pragma_table_info('minutes') WHERE name='pin'")==0)
        {
            using var migration=db.BeginTransaction();
            foreach (string table in new[]{"samples","minutes"})
                Exec($"ALTER TABLE {table} ADD COLUMN pin INTEGER; ALTER TABLE {table} ADD COLUMN pout INTEGER;");
            migration.Commit();
        }
        // A rare search with no matches may scan the entire transfer catalog.
        // WAL lets it read a snapshot while monitoring continues to append.
        reader=ReadOnly(file);
    }
    SqliteCommand Command(string sql, params object?[] values) => Build(db, sql, values);
    static SqliteCommand Build(SqliteConnection connection, string sql, params object?[] values)
    {
        var c = connection.CreateCommand();
        c.CommandText = sql;
        for (int i = 0; i < values.Length; i++) c.Parameters.AddWithValue("$" + i, values[i] ?? DBNull.Value);
        return c;
    }
    int Exec(string sql, params object?[] values)
    {
        using var c = Command(sql, values);
        return c.ExecuteNonQuery();
    }
    long? Number(string sql, params object?[] values)
    {
        using var c = Command(sql, values);
        var value = c.ExecuteScalar();
        return value is long l ? l : null;
    }

    static string? Clip(string? v, int max = 512) => v?.Length > max ? v[..max] : v;
    public Batch Append(Sample s, List<Finding> items, List<TransferRow> flows, int days)
    {
        var added = new List<Entry>();
        lock (gate)
        {
            var cutoff = s.At - Math.Clamp(days, 1, 30) * 86400000L;
            // Commit reclamation before attempting a batch. SQLITE_FULL can
            // roll back an entire transaction, including any trimming in it.
            bool reclaimed = MakeRoom();
            using var tx = db.BeginTransaction();
            var inserted = Exec("INSERT OR IGNORE INTO samples VALUES ($0,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                s.At,s.Seconds,s.Rx,s.Tx,s.Connections,s.Browsers,s.WebRx,s.WebTx,s.Keys,s.PacketsIn,s.PacketsOut);
            if (inserted != 0) Exec("""
                INSERT INTO minutes VALUES ($0,$1,$2,$3,$4,$5,$6,$7,$8,1,$9,$10)
                ON CONFLICT(at) DO UPDATE SET seconds=seconds+$1,rx=rx+$2,tx=tx+$3,connections=connections+$4,
                  browsers=browsers+$5, webrx=coalesce(webrx+$6,webrx,$6),webtx=coalesce(webtx+$7,webtx,$7),
                  keys=coalesce(keys+$8,keys,$8),n=n+1,
                  pin=coalesce(pin+$9,pin,$9),pout=coalesce(pout+$10,pout,$10)
                """,s.At / 60000 * 60000,s.Seconds,s.Rx,s.Tx,s.Connections,s.Browsers,s.WebRx,s.WebTx,s.Keys,s.PacketsIn,s.PacketsOut);
            foreach (var f in items)
            {
                long time = f.At?.ToUnixTimeMilliseconds() ?? s.At;
                if (time < cutoff) continue;
                string? stamp = Clip(f.Key);
                if (stamp != null && Number("SELECT 1 FROM events WHERE stamp=$0 AND at >= $1 LIMIT 1", stamp,
                    time - (f.Source == "Network" ? 300000 : 86400000)) != null) continue;
                using var c = Command("""
                    INSERT INTO events(at,source,severity,title,detail,ip,process,path,stamp)
                    VALUES ($0,$1,$2,$3,$4,$5,$6,$7,$8) RETURNING id
                    """, time,f.Source,f.Severity,Clip(f.Title,160),Clip(f.Detail,1400),Clip(f.Ip,80),Clip(f.Process),Clip(f.Path,1024),stamp);
                var id = (long)c.ExecuteScalar()!;
                added.Add(new(id,time,f.Source,f.Severity,f.Title,f.Detail,f.Ip,f.Process,f.Path,false));
            }
            if (flows.Count > 0)
            {
                using var cmd = Command("INSERT INTO flows VALUES (NULL,$0,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10)", new object?[11]);
                cmd.Prepare();
                foreach (var f in flows)
                {
                    if (f.At.ToUnixTimeMilliseconds() < cutoff) continue;
                    object[] data = [f.At.ToUnixTimeMilliseconds(),f.Protocol,f.Direction,f.Pid,Clip(f.Process,120)!,
                        f.LocalIp,f.LocalPort,f.RemoteIp,f.RemotePort,f.Bytes,f.Count];
                    for (int i = 0; i < data.Length; i++) cmd.Parameters[i].Value = data[i];
                    cmd.ExecuteNonQuery();
                }
            }
            var trim = s.At >= nextTrim || s.At < nextTrim - 60000;
            if (trim) Trim(s.At,cutoff);
            tx.Commit();
            if (trim || reclaimed || (stats.FirstTransfer == null && flows.Count > 0) ||
                added.Any(x => x.Severity is "critical" or "high")) RefreshStats();
            if (trim) nextTrim = s.At + 60000;
            return new(added, stats);
        }
    }

    // Keep room for the next 700-event / 512-flow batch even with long paths.
    // Measure pages in use, not file length. SQLite reuses freed pages in place.
    bool MakeRoom()
    {
        long LivePages() => Number("PRAGMA page_count")!.Value - Number("PRAGMA freelist_count")!.Value;
        if (LivePages() < pageLimit * 7 / 8) return false;
        using var tx = db.BeginTransaction();
        do
        {
            int removed = Exec("""
                DELETE FROM flows WHERE id IN (SELECT id FROM flows ORDER BY at,id LIMIT $0)
                """, pageLimit / 8);
            removed += Exec("""
                DELETE FROM events WHERE id IN
                (SELECT id FROM events WHERE severity NOT IN ('critical','high') ORDER BY at,id LIMIT $0)
                """, pageLimit / 32);
            if (removed == 0)
            {
                // Last resort if alerts alone exhaust the budget. Prefer
                // retaining unreviewed critical incidents over other records.
                removed = Exec("""
                    DELETE FROM events WHERE id IN
                    (SELECT id FROM events ORDER BY reviewed DESC, severity='critical', at,id LIMIT $0)
                    """, pageLimit / 256);
            }
            if (removed == 0) break;
        } while (LivePages() > pageLimit * 3 / 4);
        tx.Commit();
        return true;
    }

    void Trim(long now, long cutoff)
    {
        // Keep a whole first minute so charts can stitch older rollups to
        // detailed data without a partial minute or overlapping samples.
        Exec("DELETE FROM samples WHERE at < $0", (now - 3600000) / 60000 * 60000);
        Exec("DELETE FROM minutes WHERE at < $0",cutoff);
        Exec("DELETE FROM events WHERE at < $0",cutoff);
        Exec("DELETE FROM flows WHERE at < $0",cutoff);
        // Keep the newest evidence, reserving space for alerts even in noisy folders.
        Exec("DELETE FROM flows WHERE id <= (SELECT id FROM flows ORDER BY id DESC LIMIT 1 OFFSET 400000)");
        Exec("DELETE FROM events WHERE severity NOT IN ('critical','high') AND id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET 90000)");
        Exec("""
            DELETE FROM events WHERE id IN
            (SELECT id FROM events WHERE severity IN ('critical','high')
             ORDER BY reviewed, severity='critical' DESC, at DESC,id DESC LIMIT -1 OFFSET 10000)
            """);
    }

    void RefreshStats()
    {
        const string open = "SELECT count(*) FROM events WHERE severity IN ('critical','high') AND reviewed=0";
        stats = new((int)Number(open)!, (int)Number(open + " AND severity='critical'")!,
            new FileInfo(file).Length + (File.Exists(file+"-wal") ? new FileInfo(file+"-wal").Length : 0),
            Number("SELECT min(at) FROM minutes"), Number("SELECT min(at) FROM flows"));
    }
    public void Shorten(int days)
    {
        lock (gate)
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using var tx = db.BeginTransaction();
            Trim(now,now-Math.Clamp(days,1,30)*86400000L);
            tx.Commit();
            RefreshStats();
        }
    }
    public void Review(long id)
    {
        lock (gate)
        {
            Exec("UPDATE events SET reviewed=1 WHERE id=$0 AND severity IN ('high','critical')",id);
            RefreshStats();
        }
    }

    RecordingContinuity? continuity;
    internal RecordingContinuity? RecentGaps(long now)
    {
        // Only the last hour has individual sample times. Network traffic can
        // be zero while a recorder is working, so never infer gaps from bytes.
        lock(readGate)
        {
            if(continuity!=null && now-continuity.CheckedAt is >=0 and <12000)return continuity;
            try
            {
                using var command=Build(reader,"SELECT at FROM samples WHERE at BETWEEN $0 AND $1 ORDER BY at DESC LIMIT 4096",now-3600000,now);
                using var rows=command.ExecuteReader();
                long? first=null,last=null;
                int count=0;
                List<SampleGap> gaps=[];
                while(rows.Read())
                {
                    long at=rows.GetInt64(0);
                    last??=at;
                    if(first is long later && later-at>15000)
                    {
                        count++;
                        if(gaps.Count<10)gaps.Add(new(at,later));
                    }
                    first=at;
                }
                return continuity=new(now,first,last,count,gaps);
            }
            catch(SqliteException){return null;}
        }
    }

    public List<Sample> Series(int seconds, long end)
    {
        if (seconds is not (300 or 3600 or 86400 or 604800 or 2592000)) seconds = 300;
        long step = seconds * 1000L / 180;
        var start = end - seconds * 1000L;
        var result = new List<Sample>();
        lock (readGate)
        {
            // A short historical window can predate the raw sample cache or
            // straddle its boundary. Count each minute from one source only.
            using var first=Build(reader,"SELECT min(at)/60000*60000 FROM samples");
            var split = seconds > 3600 ? long.MaxValue
                : first.ExecuteScalar() as long? ?? long.MaxValue;
            using var c = Build(reader,"""
                WITH observations AS (
                    SELECT * FROM minutes WHERE at < $3
                    UNION ALL SELECT at,seconds,rx,tx,connections,browsers,webrx,webtx,keys,1,pin,pout FROM samples WHERE at >= $3
                )
                SELECT max(at),sum(seconds),sum(rx),sum(tx),round(sum(connections)*1.0/sum(n)),round(sum(browsers)*1.0/sum(n)),
                       sum(webrx),sum(webtx),sum(keys),sum(pin),sum(pout),
                       CASE WHEN count(*)>1 OR min(at)<$3 THEN min(CASE WHEN at<$3 THEN at ELSE at-cast(seconds*1000 AS INTEGER) END) END,
                       CASE WHEN count(*)>1 OR min(at)<$3 THEN max(CASE WHEN at<$3 THEN at+59999 ELSE at END) END
                FROM observations
                WHERE at >= $0 AND at <= $1 GROUP BY at/$2 ORDER BY 1
                """,start,end,step,split);
            using var r = c.ExecuteReader();
            while (r.Read()) result.Add(new(r.GetInt64(0),r.GetDouble(1),r.GetInt64(2),r.GetInt64(3),
                r.GetInt32(4),r.GetInt32(5),r.IsDBNull(6)?null:r.GetInt64(6),r.IsDBNull(7)?null:r.GetInt64(7),r.IsDBNull(8)?null:r.GetInt32(8),
                r.IsDBNull(9)?null:r.GetInt64(9),r.IsDBNull(10)?null:r.GetInt64(10),
                r.IsDBNull(11)?null:r.GetInt64(11),r.IsDBNull(12)?null:r.GetInt64(12)));
        }
        return result;
    }

    public object Read(Query q, int limit = 151)
    {
        var flows = q.View == "transfers";
        var clause = q.View switch
        {
            "alerts" => " AND severity IN ('high','critical')",
            "remote" => " AND source='Remote'",
            "files" => " AND source='Files'",
            "network" => " AND source='Network'",
            "security" => " AND source!='Network'",
            _ => ""
        };
        if (!flows)
            clause += q.Level switch
            {
                "open" => " AND reviewed=0 AND severity IN ('high','critical')",
                "reviewed" => " AND reviewed=1",
                "high" or "critical" or "info" or "notice" => " AND severity=$4",
                _ => ""
            };
        if (q.Text.Length > 0)
            clause += flows
              ? " AND instr(lower(process||' '||localip||':'||localport||' '||remoteip||':'||remoteport||' '||direction||' '||protocol||' '||pid),lower($3))>0"
              : " AND instr(lower(source||' '||title||' '||detail||' '||coalesce(ip,'')||' '||coalesce(process,'')||' '||coalesce(path,'')),lower($3))>0";
        lock (readGate)
        {
            using var c = Build(reader,$"SELECT * FROM {(flows ? "flows" : "events")} WHERE at BETWEEN $0 AND $1{clause} ORDER BY at DESC,id DESC LIMIT $5 OFFSET $2",
                q.Start,q.End == 0 ? long.MaxValue : q.End,Math.Clamp(q.Offset,0,500000),Clip(q.Text,150),q.Level,limit);
            using var r = c.ExecuteReader();
            string? Str(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            if (flows)
            {
                var rows = new List<FlowEntry>();
                while (r.Read()) rows.Add(new(r.GetInt64(0),r.GetInt64(1),r.GetString(2),r.GetString(3),r.GetInt32(4),r.GetString(5),r.GetString(6),r.GetInt32(7),r.GetString(8),r.GetInt32(9),r.GetInt64(10),r.GetInt64(11)));
                return rows;
            }
            var events = new List<Entry>();
            while (r.Read()) events.Add(new(r.GetInt64(0),r.GetInt64(1),r.GetString(2),r.GetString(3),r.GetString(4),r.GetString(5),Str(6),Str(7),Str(8),r.GetBoolean(9)));
            return events;
        }
    }
    public void Dispose()
    {
        lock (readGate) reader.Dispose();
        lock (gate) db.Dispose();
    }
}
