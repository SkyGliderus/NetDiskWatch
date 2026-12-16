using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using Microsoft.Data.Sqlite;

namespace NetDiskWatch;

public sealed class DatabaseService
{
    public string DbPath { get; }

    public DatabaseService(string? customDirectory = null)
    {
        var folder = string.IsNullOrWhiteSpace(customDirectory)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetDiskWatch")
            : customDirectory;
        Directory.CreateDirectory(folder);
        DbPath = Path.Combine(folder, "history.db");
        Initialize();
    }

    private void Initialize()
    {
        using var conn = CreateConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS ActivitySlices (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                TimestampUnix INTEGER NOT NULL,
                Pid INTEGER NOT NULL,
                ProcessName TEXT NOT NULL,
                ExePath TEXT NOT NULL,
                Publisher TEXT NOT NULL,
                CommandLine TEXT NOT NULL,
                ParentInfo TEXT NOT NULL,
                SourceType TEXT NOT NULL,
                AttributionDetails TEXT NOT NULL,
                BytesDownloaded INTEGER NOT NULL,
                BytesWritten INTEGER NOT NULL,
                Endpoints TEXT NOT NULL,
                WrittenFiles TEXT NOT NULL,
                BitsInfo TEXT NOT NULL,
                Protocols TEXT NOT NULL DEFAULT '',
                EndpointsJson TEXT NOT NULL DEFAULT '',
                SliceCount INTEGER NOT NULL DEFAULT 1,
                IsCompressed INTEGER NOT NULL DEFAULT 0,
                ThreatColor TEXT NOT NULL DEFAULT '',
                ThreatDetails TEXT NOT NULL DEFAULT '',
                ProcessUser TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS IX_ActivitySlices_Timestamp ON ActivitySlices(TimestampUnix);
            """;
        cmd.ExecuteNonQuery();

        MigrateColumns(conn);
    }

    private static void MigrateColumns(SqliteConnection conn)
    {
        var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var check = conn.CreateCommand())
        {
            check.CommandText = "PRAGMA table_info(ActivitySlices);";
            using var reader = check.ExecuteReader();
            while (reader.Read())
                existing.Add(reader.GetString(1));
        }

        if (!existing.Contains("Protocols"))
        {
            using var c = conn.CreateCommand();
            c.CommandText = "ALTER TABLE ActivitySlices ADD COLUMN Protocols TEXT NOT NULL DEFAULT '';";
            c.ExecuteNonQuery();
        }
        if (!existing.Contains("EndpointsJson"))
        {
            using var c = conn.CreateCommand();
            c.CommandText = "ALTER TABLE ActivitySlices ADD COLUMN EndpointsJson TEXT NOT NULL DEFAULT '';";
            c.ExecuteNonQuery();
        }
        if (!existing.Contains("SliceCount"))
        {
            using var c = conn.CreateCommand();
            c.CommandText = "ALTER TABLE ActivitySlices ADD COLUMN SliceCount INTEGER NOT NULL DEFAULT 1;";
            c.ExecuteNonQuery();
        }
        if (!existing.Contains("IsCompressed"))
        {
            using var c = conn.CreateCommand();
            c.CommandText = "ALTER TABLE ActivitySlices ADD COLUMN IsCompressed INTEGER NOT NULL DEFAULT 0;";
            c.ExecuteNonQuery();
        }
        if (!existing.Contains("ThreatColor"))
        {
            using var c = conn.CreateCommand();
            c.CommandText = "ALTER TABLE ActivitySlices ADD COLUMN ThreatColor TEXT NOT NULL DEFAULT '';";
            c.ExecuteNonQuery();
        }
        if (!existing.Contains("ThreatDetails"))
        {
            using var c = conn.CreateCommand();
            c.CommandText = "ALTER TABLE ActivitySlices ADD COLUMN ThreatDetails TEXT NOT NULL DEFAULT '';";
            c.ExecuteNonQuery();
        }
        if (!existing.Contains("ProcessUser"))
        {
            using var c = conn.CreateCommand();
            c.CommandText = "ALTER TABLE ActivitySlices ADD COLUMN ProcessUser TEXT NOT NULL DEFAULT '';";
            c.ExecuteNonQuery();
        }
    }

    private SqliteConnection CreateConnection()
    {
        var conn = new SqliteConnection($"Data Source={DbPath}");
        conn.Open();
        return conn;
    }

    public void InsertBatch(IEnumerable<ActivityRecord> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        var list = records.ToList();
        if (list.Count == 0) return;

        using var conn = CreateConnection();
        using var tx = conn.BeginTransaction();
        InsertBatchInternal(conn, tx, list, isCompressed: false);
        tx.Commit();
    }

    private static void InsertBatchInternal(SqliteConnection conn, SqliteTransaction tx, List<ActivityRecord> list, bool isCompressed)
    {
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO ActivitySlices
            (TimestampUnix, Pid, ProcessName, ExePath, Publisher, CommandLine, ParentInfo,
             SourceType, AttributionDetails, BytesDownloaded, BytesWritten, Endpoints,
             WrittenFiles, BitsInfo, Protocols, EndpointsJson, SliceCount, IsCompressed,
             ThreatColor, ThreatDetails, ProcessUser)
            VALUES
            (@ts, @pid, @pname, @exe, @pub, @cmd, @parent,
             @stype, @adet, @dl, @wr, @ep,
             @files, @bits, @proto, @epjson, @scount, @comp,
             @tcol, @tdet, @puser);
            """;

        var pTs = cmd.Parameters.Add("@ts", SqliteType.Integer);
        var pPid = cmd.Parameters.Add("@pid", SqliteType.Integer);
        var pName = cmd.Parameters.Add("@pname", SqliteType.Text);
        var pExe = cmd.Parameters.Add("@exe", SqliteType.Text);
        var pPub = cmd.Parameters.Add("@pub", SqliteType.Text);
        var pCmd = cmd.Parameters.Add("@cmd", SqliteType.Text);
        var pPar = cmd.Parameters.Add("@parent", SqliteType.Text);
        var pStype = cmd.Parameters.Add("@stype", SqliteType.Text);
        var pAdet = cmd.Parameters.Add("@adet", SqliteType.Text);
        var pDl = cmd.Parameters.Add("@dl", SqliteType.Integer);
        var pWr = cmd.Parameters.Add("@wr", SqliteType.Integer);
        var pEp = cmd.Parameters.Add("@ep", SqliteType.Text);
        var pFiles = cmd.Parameters.Add("@files", SqliteType.Text);
        var pBits = cmd.Parameters.Add("@bits", SqliteType.Text);
        var pProto = cmd.Parameters.Add("@proto", SqliteType.Text);
        var pEpJson = cmd.Parameters.Add("@epjson", SqliteType.Text);
        var pScount = cmd.Parameters.Add("@scount", SqliteType.Integer);
        var pComp = cmd.Parameters.Add("@comp", SqliteType.Integer);
        var pTcol = cmd.Parameters.Add("@tcol", SqliteType.Text);
        var pTdet = cmd.Parameters.Add("@tdet", SqliteType.Text);
        var pUser = cmd.Parameters.Add("@puser", SqliteType.Text);

        foreach (var r in list)
        {
            pTs.Value = r.TimestampUnix;
            pPid.Value = r.Pid;
            pName.Value = r.ProcessName;
            pExe.Value = r.ExePath;
            pPub.Value = r.Publisher;
            pCmd.Value = r.CommandLine;
            pPar.Value = r.ParentInfo;
            pStype.Value = r.SourceType;
            pAdet.Value = r.AttributionDetails;
            pDl.Value = r.BytesDownloaded;
            pWr.Value = r.BytesWritten;
            pEp.Value = r.Endpoints;
            pFiles.Value = r.WrittenFiles;
            pBits.Value = r.BitsInfo;
            pProto.Value = r.Protocols;
            pEpJson.Value = r.EndpointsJson;
            pScount.Value = r.SliceCount;
            pComp.Value = isCompressed ? 1 : 0;
            pTcol.Value = r.ThreatColor;
            pTdet.Value = r.ThreatDetails;
            pUser.Value = r.ProcessUser;
            cmd.ExecuteNonQuery();
        }
    }

    public List<ActivityRecord> GetRecords(
        DateTime fromLocal,
        DateTime toLocal,
        string? searchText = null,
        bool hideBrowsers = false,
        Func<string, string?, string?, bool>? isBrowserPredicate = null)
    {
        var fromUnix = new DateTimeOffset(fromLocal).ToUnixTimeSeconds();
        var toUnix = new DateTimeOffset(toLocal).ToUnixTimeSeconds();

        var result = new List<ActivityRecord>();
        using var conn = CreateConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT Id, TimestampUnix, Pid, ProcessName, ExePath, Publisher, CommandLine, ParentInfo,
                   SourceType, AttributionDetails, BytesDownloaded, BytesWritten, Endpoints,
                   WrittenFiles, BitsInfo, Protocols, EndpointsJson, SliceCount, ThreatColor, ThreatDetails, ProcessUser
            FROM ActivitySlices
            WHERE TimestampUnix >= @from AND TimestampUnix <= @to
            ORDER BY TimestampUnix DESC;
            """;
        cmd.Parameters.AddWithValue("@from", fromUnix);
        cmd.Parameters.AddWithValue("@to", toUnix);

        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var rec = ReadRecord(reader);

            if (hideBrowsers && isBrowserPredicate != null && isBrowserPredicate(rec.ProcessName, rec.Publisher, rec.ExePath))
                continue;

            if (!string.IsNullOrWhiteSpace(searchText) && !MatchesSearch(rec, searchText))
                continue;

            result.Add(rec);
        }

        return result;
    }

    public List<ProcessSummaryRow> BuildSummaries(List<ActivityRecord> records, long minTotalBytes)
    {
        ArgumentNullException.ThrowIfNull(records);

        return records
            .GroupBy(GetProcessGroupKey)
            .Select(g =>
            {
                var ordered = g.OrderByDescending(x => x.TimestampUnix).ToList();
                var latest = ordered[0];

                var mergedStats = MergeEndpointStats(ordered.SelectMany(x => x.ParsedEndpoints));
                var protocols = ordered
                    .SelectMany(x => x.Protocols.Split(',', StringSplitOptions.RemoveEmptyEntries))
                    .Select(s => s.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                var endpointsText = mergedStats.Count > 0
                    ? string.Join("\n", mergedStats.Take(12).Select(e => e.DisplayHost))
                    : string.Join("\n", ordered.SelectMany(x => x.Endpoints.Split('\n', StringSplitOptions.RemoveEmptyEntries)).Distinct().Take(12));

                var files = ordered
                    .SelectMany(x => x.WrittenFiles.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    .Select(s => s.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(20);

                var bits = ordered
                    .SelectMany(x => x.BitsInfo.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    .Select(s => s.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(10);

                var bestColor = "";
                foreach (var item in ordered)
                    bestColor = ThreatColorPriority.PickHighest(bestColor, item.ThreatColor);

                var threats = ordered
                    .SelectMany(x => x.ThreatDetails.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    .Select(s => s.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(5);

                var bestSource = ordered
                    .Select(x => x.SourceType)
                    .FirstOrDefault(s => s is "Служба" or "Планировщик" or "Автозагрузка")
                    ?? latest.SourceType;

                var bestUser = ordered
                    .Select(x => x.ProcessUser)
                    .FirstOrDefault(u => !string.IsNullOrWhiteSpace(u))
                    ?? "";

                return new ProcessSummaryRow
                {
                    Key = g.Key,
                    ProcessName = latest.ProcessName,
                    ExePath = latest.ExePath,
                    Publisher = latest.Publisher,
                    CommandLine = latest.CommandLine,
                    ParentInfo = latest.ParentInfo,
                    ProcessUser = bestUser,
                    SourceType = bestSource,
                    AttributionDetails = latest.AttributionDetails,
                    TotalDownloaded = ordered.Sum(x => x.BytesDownloaded),
                    TotalWritten = ordered.Sum(x => x.BytesWritten),
                    LastSeenLocal = latest.TimestampLocal,
                    Endpoints = endpointsText,
                    Protocols = string.Join(", ", protocols.Take(5)),
                    EndpointStats = mergedStats,
                    WrittenFiles = string.Join("\n", files),
                    BitsInfo = string.Join("\n", bits),
                    EventsCount = ordered.Sum(x => Math.Max(1, x.SliceCount)),
                    ThreatColor = bestColor,
                    ThreatDetails = string.Join("\n", threats)
                };
            })
            .Where(s => s.TotalDownloaded >= minTotalBytes)
            .OrderByDescending(s => s.TotalDownloaded)
            .ToList();
    }

    public List<HistogramBucket> BuildHistogram(List<ActivityRecord> records, DateTime fromLocal, DateTime toLocal)
    {
        ArgumentNullException.ThrowIfNull(records);

        var span = toLocal - fromLocal;
        TimeSpan step;
        string format;

        if (span.TotalHours <= 2.5)
        {
            step = TimeSpan.FromMinutes(5);
            format = "HH:mm";
        }
        else if (span.TotalHours <= 48)
        {
            step = TimeSpan.FromHours(1);
            format = span.TotalHours <= 24 ? "HH:00" : "dd.MM HH:00";
        }
        else
        {
            step = TimeSpan.FromDays(1);
            format = "dd.MM";
        }

        DateTime cursor = step.TotalDays >= 1
            ? fromLocal.Date
            : step.TotalHours >= 1
                ? new DateTime(fromLocal.Year, fromLocal.Month, fromLocal.Day, fromLocal.Hour, 0, 0)
                : new DateTime(fromLocal.Year, fromLocal.Month, fromLocal.Day, fromLocal.Hour, (fromLocal.Minute / 5) * 5, 0);

        var buckets = new List<HistogramBucket>();
        while (cursor <= toLocal)
        {
            var next = cursor.Add(step);
            var inBucket = records.Where(r => r.TimestampLocal >= cursor && r.TimestampLocal < next).ToList();
            var total = inBucket.Sum(r => r.BytesDownloaded);
            var top = inBucket
                .GroupBy(r => r.ProcessName)
                .OrderByDescending(g => g.Sum(x => x.BytesDownloaded))
                .Select(g => $"{g.Key} ({ByteFormatter.Format(g.Sum(x => x.BytesDownloaded))})")
                .FirstOrDefault() ?? "";

            buckets.Add(new HistogramBucket
            {
                StartLocal = cursor,
                EndLocal = next,
                Label = cursor.ToString(format, CultureInfo.CurrentCulture),
                TotalBytes = total,
                TopProcess = top
            });

            cursor = next;
        }

        var maxBytes = buckets.Count > 0 ? buckets.Max(b => b.TotalBytes) : 0;
        const double maxHeightPx = 95.0;

        foreach (var b in buckets)
        {
            b.BarHeight = maxBytes > 0 && b.TotalBytes > 0
                ? Math.Max(4.0, (double)b.TotalBytes / maxBytes * maxHeightPx)
                : 2.0;
        }

        return buckets;
    }

    public (long Count, long TodayBytes, long DbFileSizeBytes) GetStats()
    {
        var startOfDay = new DateTimeOffset(DateTime.Today).ToUnixTimeSeconds();
        long count = 0;
        long todayBytes = 0;

        using var conn = CreateConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT
                (SELECT COUNT(*) FROM ActivitySlices),
                (SELECT COALESCE(SUM(BytesDownloaded), 0) FROM ActivitySlices WHERE TimestampUnix >= @today);
            """;
        cmd.Parameters.AddWithValue("@today", startOfDay);
        using var reader = cmd.ExecuteReader();
        if (reader.Read())
        {
            count = reader.GetInt64(0);
            todayBytes = reader.GetInt64(1);
        }

        long fileSize = File.Exists(DbPath) ? new FileInfo(DbPath).Length : 0;
        return (count, todayBytes, fileSize);
    }

    public (int DeletedRows, int CompressedFromRows, int CompressedToRows) RunMaintenance(
        bool doCompress, int compressOlderThanDays,
        bool doDelete, int deleteOlderThanDays)
    {
        int deleted = 0;
        int compressedFrom = 0;
        int compressedTo = 0;

        using var conn = CreateConnection();
        using (var tx = conn.BeginTransaction())
        {
            if (doDelete && deleteOlderThanDays > 0)
            {
                var deleteCutoff = DateTimeOffset.UtcNow.AddDays(-deleteOlderThanDays).ToUnixTimeSeconds();
                using var delCmd = conn.CreateCommand();
                delCmd.Transaction = tx;
                delCmd.CommandText = "DELETE FROM ActivitySlices WHERE TimestampUnix < @cutoff;";
                delCmd.Parameters.AddWithValue("@cutoff", deleteCutoff);
                deleted = delCmd.ExecuteNonQuery();
            }

            if (doCompress && compressOlderThanDays > 0)
            {
                var compressCutoff = DateTimeOffset.UtcNow.AddDays(-compressOlderThanDays).ToUnixTimeSeconds();
                var oldRows = new List<ActivityRecord>();

                using (var sel = conn.CreateCommand())
                {
                    sel.Transaction = tx;
                    sel.CommandText = """
                        SELECT Id, TimestampUnix, Pid, ProcessName, ExePath, Publisher, CommandLine, ParentInfo,
                               SourceType, AttributionDetails, BytesDownloaded, BytesWritten, Endpoints,
                               WrittenFiles, BitsInfo, Protocols, EndpointsJson, SliceCount, ThreatColor, ThreatDetails, ProcessUser
                        FROM ActivitySlices
                        WHERE TimestampUnix < @cutoff AND IsCompressed = 0;
                        """;
                    sel.Parameters.AddWithValue("@cutoff", compressCutoff);
                    using var reader = sel.ExecuteReader();
                    while (reader.Read())
                        oldRows.Add(ReadRecord(reader));
                }

                if (oldRows.Count > 0)
                {
                    compressedFrom = oldRows.Count;

                    var grouped = oldRows
                        .GroupBy(r => new { HourUnix = (r.TimestampUnix / 3600) * 3600, ProcKey = GetProcessGroupKey(r) })
                        .Select(g =>
                        {
                            var ordered = g.OrderByDescending(x => x.TimestampUnix).ToList();
                            var latest = ordered[0];
                            var mergedEp = MergeEndpointStats(ordered.SelectMany(x => x.ParsedEndpoints));
                            var protos = ordered
                                .SelectMany(x => x.Protocols.Split(',', StringSplitOptions.RemoveEmptyEntries))
                                .Select(s => s.Trim())
                                .Distinct(StringComparer.OrdinalIgnoreCase);

                            var bestColor = "";
                            foreach (var item in ordered)
                                bestColor = ThreatColorPriority.PickHighest(bestColor, item.ThreatColor);

                            return new ActivityRecord
                            {
                                TimestampUnix = g.Key.HourUnix,
                                Pid = latest.Pid,
                                ProcessName = latest.ProcessName,
                                ExePath = latest.ExePath,
                                Publisher = latest.Publisher,
                                CommandLine = latest.CommandLine,
                                ParentInfo = latest.ParentInfo,
                                ProcessUser = ordered.Select(x => x.ProcessUser).FirstOrDefault(u => !string.IsNullOrWhiteSpace(u)) ?? "",
                                SourceType = latest.SourceType,
                                AttributionDetails = latest.AttributionDetails,
                                BytesDownloaded = ordered.Sum(x => x.BytesDownloaded),
                                BytesWritten = ordered.Sum(x => x.BytesWritten),
                                Endpoints = string.Join("\n", mergedEp.Take(12).Select(e => e.DisplayHost)),
                                EndpointsJson = EndpointSerializer.Serialize(mergedEp.Take(25)),
                                Protocols = string.Join(", ", protos.Take(5)),
                                WrittenFiles = string.Join("\n", ordered.SelectMany(x => x.WrittenFiles.Split('\n', StringSplitOptions.RemoveEmptyEntries)).Distinct().Take(15)),
                                BitsInfo = string.Join("\n", ordered.SelectMany(x => x.BitsInfo.Split('\n', StringSplitOptions.RemoveEmptyEntries)).Distinct().Take(8)),
                                SliceCount = ordered.Sum(x => Math.Max(1, x.SliceCount)),
                                ThreatColor = bestColor,
                                ThreatDetails = string.Join("\n", ordered.SelectMany(x => x.ThreatDetails.Split('\n', StringSplitOptions.RemoveEmptyEntries)).Distinct().Take(5))
                            };
                        })
                        .ToList();

                    using var delOld = conn.CreateCommand();
                    delOld.Transaction = tx;
                    delOld.CommandText = "DELETE FROM ActivitySlices WHERE TimestampUnix < @cutoff AND IsCompressed = 0;";
                    delOld.Parameters.AddWithValue("@cutoff", compressCutoff);
                    delOld.ExecuteNonQuery();

                    InsertBatchInternal(conn, tx, grouped, isCompressed: true);
                    compressedTo = grouped.Count;
                }
            }

            tx.Commit();
        }

        if (deleted > 0 || compressedFrom > 0)
        {
            using var vac = conn.CreateCommand();
            vac.CommandText = "PRAGMA wal_checkpoint(TRUNCATE); VACUUM;";
            vac.ExecuteNonQuery();
        }

        return (deleted, compressedFrom, compressedTo);
    }

    public void ClearAll()
    {
        using var conn = CreateConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM ActivitySlices; PRAGMA wal_checkpoint(TRUNCATE); VACUUM;";
        cmd.ExecuteNonQuery();
    }

    private static ActivityRecord ReadRecord(SqliteDataReader reader) => new()
    {
        Id = reader.GetInt64(0),
        TimestampUnix = reader.GetInt64(1),
        Pid = reader.GetInt32(2),
        ProcessName = reader.GetString(3),
        ExePath = reader.GetString(4),
        Publisher = reader.GetString(5),
        CommandLine = reader.GetString(6),
        ParentInfo = reader.GetString(7),
        SourceType = reader.GetString(8),
        AttributionDetails = reader.GetString(9),
        BytesDownloaded = reader.GetInt64(10),
        BytesWritten = reader.GetInt64(11),
        Endpoints = reader.GetString(12),
        WrittenFiles = reader.GetString(13),
        BitsInfo = reader.GetString(14),
        Protocols = reader.GetString(15),
        EndpointsJson = reader.GetString(16),
        SliceCount = reader.GetInt32(17),
        ThreatColor = reader.GetString(18),
        ThreatDetails = reader.GetString(19),
        ProcessUser = reader.GetString(20)
    };

    private static string GetProcessGroupKey(ActivityRecord r)
    {
        if (r.ProcessName.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
            return $"svchost|{r.CommandLine}";
        return !string.IsNullOrWhiteSpace(r.ExePath) ? r.ExePath.ToLowerInvariant() : r.ProcessName.ToLowerInvariant();
    }

    private static List<EndpointStat> MergeEndpointStats(IEnumerable<EndpointStat> items)
    {
        return items
            .GroupBy(e => $"{e.Host.ToLowerInvariant()}|{e.Ip}|{e.Protocol}")
            .Select(g =>
            {
                var first = g.First();
                var bestColor = "";
                var bestFeed = "";
                foreach (var x in g)
                {
                    if (ThreatColorPriority.Rank(x.ThreatColor) > ThreatColorPriority.Rank(bestColor))
                    {
                        bestColor = x.ThreatColor;
                        bestFeed = x.ThreatFeed;
                    }
                }
                return new EndpointStat
                {
                    Host = first.Host,
                    Ip = first.Ip,
                    Protocol = first.Protocol,
                    Bytes = g.Sum(x => x.Bytes),
                    ThreatColor = bestColor,
                    ThreatFeed = bestFeed
                };
            })
            .OrderByDescending(e => e.Bytes)
            .ToList();
    }

    private static bool MatchesSearch(ActivityRecord r, string q) =>
        r.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        r.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        r.ExePath.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        r.ProcessUser.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        r.Endpoints.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        r.Protocols.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        r.WrittenFiles.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        r.AttributionDetails.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        r.ThreatDetails.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        r.BitsInfo.Contains(q, StringComparison.OrdinalIgnoreCase);
}