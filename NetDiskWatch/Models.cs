using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Diagnostics.CodeAnalysis;

namespace NetDiskWatch;

public sealed class ThreatFeedConfig
{
    public string Name { get; set; } = "";

    [SuppressMessage("Design", "CA1056:URI-like properties should not be strings", Justification = "Supports both URLs and local file paths in UI")]
    public string Url { get; set; } = "";

    public bool Enabled { get; set; } = true;
    public string Color { get; set; } = "Red";
    public string LastStatus { get; set; } = "";
}

public sealed class AppSettings
{
    public string LanguagePreference { get; set; } = "Auto";
    public string ThemePreference { get; set; } = "System";
    public long MinRecordBytes { get; set; } = 16 * 1024;
    public List<string> ExcludedProcesses { get; set; } = new();
    public List<string> BrowserProcesses { get; set; } = CreateDefaultBrowsers();
    public bool StartMinimized { get; set; }
    public bool AutoCompressEnabled { get; set; } = true;
    public int CompressOlderThanDays { get; set; } = 7;
    public bool AutoDeleteEnabled { get; set; } = true;
    public int DeleteOlderThanDays { get; set; } = 90;
    public DateTime? LastMaintenanceUtc { get; set; }

    public bool ThreatAlertsEnabled { get; set; } = true;
    public bool LargeDownloadAlertEnabled { get; set; } = true;
    public int LargeDownloadAlertMb { get; set; } = 100;
    public DateTime? LastFeedsUpdateUtc { get; set; }
    public List<ThreatFeedConfig> ThreatFeeds { get; set; } = CreateDefaultFeeds();

    public static List<string> CreateDefaultBrowsers() =>
    [
        "chrome",
        "msedge",
        "firefox",
        "opera",
        "brave",
        "vivaldi",
        "yandex",
        "browser|Yandex"
    ];

    public static List<ThreatFeedConfig> CreateDefaultFeeds() =>
    [
        new ThreatFeedConfig
        {
            Name = "Feodo Tracker (Botnet C2 IPs)",
            Url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
            Enabled = true,
            Color = "Red"
        },
        new ThreatFeedConfig
        {
            Name = "HaGeZi TIF (Malware / Phishing Domains)",
            Url = "https://raw.githubusercontent.com/cbuijs/hagezi/refs/heads/main/lists/tif/domains",
            Enabled = true,
            Color = "Red"
        },
        new ThreatFeedConfig
        {
            Name = "Spamhaus DROP (Malicious Subnets)",
            Url = "https://www.spamhaus.org/drop/drop.txt",
            Enabled = true,
            Color = "Red"
        },
        new ThreatFeedConfig
        {
            Name = "Ads & Trackers (StevenBlack)",
            Url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            Enabled = false,
            Color = "Yellow"
        }
    ];
}

public sealed class ToastAlertEventArgs : EventArgs
{
    public string Title { get; init; } = "";
    public string Message { get; init; } = "";
    public string ColorType { get; init; } = "Red";
}

public sealed class EndpointStat
{
    public string Host { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Protocol { get; set; } = "";
    public long Bytes { get; set; }
    public string ThreatColor { get; set; } = "";
    public string ThreatFeed { get; set; } = "";

    public string DisplayHost =>
        string.IsNullOrWhiteSpace(Ip) || string.IsNullOrWhiteSpace(Host) || Host.Equals(Ip, StringComparison.OrdinalIgnoreCase)
            ? (string.IsNullOrWhiteSpace(Host) ? Ip : Host)
            : $"{Host} ({Ip})";

    public string BytesFormatted => Bytes > 0 ? ByteFormatter.Format(Bytes) : "—";
}

public sealed class AttributionResult
{
    public string ExePath { get; set; } = "";
    public string Publisher { get; set; } = "";
    public string Description { get; set; } = "";
    public string ParentInfo { get; set; } = "";
    public string ProcessUser { get; set; } = "";
    public string PrimarySourceType { get; set; } = "Вручную";
    public List<string> Findings { get; } = new();
}

public sealed class ActivityRecord
{
    public long Id { get; set; }
    public long TimestampUnix { get; set; }
    public int Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public string ExePath { get; set; } = "";
    public string Publisher { get; set; } = "";
    public string CommandLine { get; set; } = "";
    public string ParentInfo { get; set; } = "";
    public string ProcessUser { get; set; } = "";
    public string SourceType { get; set; } = "Вручную";
    public string AttributionDetails { get; set; } = "";
    public long BytesDownloaded { get; set; }
    public long BytesWritten { get; set; }
    public string Endpoints { get; set; } = "";
    public string EndpointsJson { get; set; } = "";
    public string Protocols { get; set; } = "";
    public string WrittenFiles { get; set; } = "";
    public string BitsInfo { get; set; } = "";
    public int SliceCount { get; set; } = 1;
    public string ThreatColor { get; set; } = "";
    public string ThreatDetails { get; set; } = "";

    public DateTime TimestampLocal => DateTimeOffset.FromUnixTimeSeconds(TimestampUnix).LocalDateTime;
    public string TimeFormatted => TimestampLocal.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.CurrentCulture);
    public string DownloadedFormatted => ByteFormatter.Format(BytesDownloaded);
    public string WrittenFormatted => ByteFormatter.Format(BytesWritten);
    public string DisplayApp => string.IsNullOrWhiteSpace(Publisher) ? ProcessName : $"{ProcessName} ({Publisher})";
    public string SourceIcon => SourceBadgeHelper.GetIcon(SourceType);
    public string SourceShort => SourceBadgeHelper.GetShortLabel(SourceType);
    public string AttributionDisplay => AttributionFormatter.Localize(AttributionDetails);
    public string EndpointsLine => ByteFormatter.ToSingleLine(Endpoints);
    public string WrittenFilesLine => ByteFormatter.ToSingleLine(AttributionFormatter.LocalizeFileUnits(WrittenFiles));

    public List<EndpointStat> ParsedEndpoints => EndpointSerializer.Deserialize(EndpointsJson, Endpoints);
}

public sealed class ProcessSummaryRow
{
    public string Key { get; set; } = "";
    public string ProcessName { get; set; } = "";
    public string ExePath { get; set; } = "";
    public string Publisher { get; set; } = "";
    public string CommandLine { get; set; } = "";
    public string ParentInfo { get; set; } = "";
    public string ProcessUser { get; set; } = "";
    public string SourceType { get; set; } = "";
    public string AttributionDetails { get; set; } = "";
    public long TotalDownloaded { get; set; }
    public long TotalWritten { get; set; }
    public DateTime LastSeenLocal { get; set; }
    public string Endpoints { get; set; } = "";
    public string Protocols { get; set; } = "";
    public List<EndpointStat> EndpointStats { get; set; } = new();
    public string WrittenFiles { get; set; } = "";
    public string BitsInfo { get; set; } = "";
    public int EventsCount { get; set; }
    public string ThreatColor { get; set; } = "";
    public string ThreatDetails { get; set; } = "";

    public string TimeFormatted => LastSeenLocal.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.CurrentCulture);
    public string DownloadedFormatted => ByteFormatter.Format(TotalDownloaded);
    public string WrittenFormatted => ByteFormatter.Format(TotalWritten);
    public string DisplayApp => string.IsNullOrWhiteSpace(Publisher) ? ProcessName : $"{ProcessName} ({Publisher})";
    public string SourceIcon => SourceBadgeHelper.GetIcon(SourceType);
    public string SourceShort => SourceBadgeHelper.GetShortLabel(SourceType);
    public string AttributionDisplay => AttributionFormatter.Localize(AttributionDetails);
    public string EndpointsLine => ByteFormatter.ToSingleLine(Endpoints);
}

public sealed class HistogramBucket
{
    public DateTime StartLocal { get; set; }
    public DateTime EndLocal { get; set; }
    public string Label { get; set; } = "";
    public long TotalBytes { get; set; }
    public string TopProcess { get; set; } = "";
    public double BarHeight { get; set; }
    public bool IsSelected { get; set; }

    public string TooltipText =>
        string.Create(CultureInfo.CurrentCulture, $"{StartLocal:dd.MM HH:mm} – {EndLocal:HH:mm}\n{Loc.Get("Loc_HistTipDownloaded")}: {ByteFormatter.Format(TotalBytes)}") +
        (string.IsNullOrWhiteSpace(TopProcess) ? "" : $"\n{Loc.Get("Loc_HistTipTop")}: {TopProcess}");
}

public static class AttributionFormatter
{
    public const string LegacyManualMarker =
        "[ИСТОЧНИК] Не найдено в службах, планировщике и автозагрузке (запущено вручную или внутренним механизмом программы).";

    public static string Localize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";

        if (raw.Trim() == LegacyManualMarker)
        {
            return Loc.IsRussian
                ? "Вручную / внутренний запуск (в службах, планировщике и автозагрузке не найдено)"
                : "Manual / internal launch (no service, scheduled task, or autorun found)";
        }

        if (Loc.IsRussian) return raw;

        return raw
            .Replace("[BITS-Заказчик]", "[BITS-Client]", StringComparison.Ordinal)
            .Replace("[СЛУЖБА]", "[SERVICE]", StringComparison.Ordinal)
            .Replace("| Тип запуска:", "| Start:", StringComparison.Ordinal)
            .Replace("| Реестр:", "| Registry:", StringComparison.Ordinal)
            .Replace("[ПЛАНИРОВЩИК]", "[SCHEDULER]", StringComparison.Ordinal)
            .Replace("(Вкл, триггер:", "(Enabled, trigger:", StringComparison.Ordinal)
            .Replace("(Откл, триггер:", "(Disabled, trigger:", StringComparison.Ordinal)
            .Replace("Без триггера", "No trigger", StringComparison.Ordinal)
            .Replace("[АВТОЗАГРУЗКА]", "[AUTORUN]", StringComparison.Ordinal)
            .Replace("Папка Автозагрузка (User)", "Startup folder (User)", StringComparison.Ordinal)
            .Replace("Папка Автозагрузка (All Users)", "Startup folder (All Users)", StringComparison.Ordinal)
            .Replace(LegacyManualMarker, "Manual / internal launch (no service, scheduled task, or autorun found)", StringComparison.Ordinal);
    }

    public static string LocalizeFileUnits(string? files)
    {
        if (string.IsNullOrWhiteSpace(files)) return "";
        if (Loc.IsRussian)
        {
            return files
                .Replace(" B)", " Б)", StringComparison.Ordinal)
                .Replace(" KB)", " КБ)", StringComparison.Ordinal)
                .Replace(" MB)", " МБ)", StringComparison.Ordinal)
                .Replace(" GB)", " ГБ)", StringComparison.Ordinal);
        }
        return files
            .Replace(" Б)", " B)", StringComparison.Ordinal)
            .Replace(" КБ)", " KB)", StringComparison.Ordinal)
            .Replace(" МБ)", " MB)", StringComparison.Ordinal)
            .Replace(" ГБ)", " GB)", StringComparison.Ordinal);
    }
}

public static class ThreatColorPriority
{
    public static int Rank(string? color) => color switch
    {
        "Red" => 4,
        "Orange" => 3,
        "Purple" => 2,
        "Yellow" => 1,
        _ => 0
    };

    public static string PickHighest(string? a, string? b) =>
        Rank(a) >= Rank(b) ? (a ?? "") : (b ?? "");
}

public static class SourceBadgeHelper
{
    public static string GetIcon(string sourceType) => sourceType switch
    {
        "Служба" => "⚙",
        "Планировщик" => "🕒",
        "Автозагрузка" => "🚀",
        _ => "👤"
    };

    public static string GetShortLabel(string sourceType) => sourceType switch
    {
        "Служба" => Loc.Get("Loc_SrcService"),
        "Планировщик" => Loc.Get("Loc_SrcTask"),
        "Автозагрузка" => Loc.Get("Loc_SrcAutorun"),
        _ => Loc.Get("Loc_SrcManual")
    };
}

public static class EndpointSerializer
{
    public static string Serialize(IEnumerable<EndpointStat> stats) =>
        JsonSerializer.Serialize(stats);

    public static List<EndpointStat> Deserialize(string? json, string? legacyEndpoints = null)
    {
        if (!string.IsNullOrWhiteSpace(json))
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<List<EndpointStat>>(json);
                if (parsed != null) return parsed;
            }
            catch { }
        }

        var fallback = new List<EndpointStat>();
        if (!string.IsNullOrWhiteSpace(legacyEndpoints))
        {
            foreach (var line in legacyEndpoints.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                fallback.Add(new EndpointStat { Host = line.Trim(), Ip = "", Protocol = "v1", Bytes = 0 });
            }
        }
        return fallback;
    }
}

public static class ByteFormatter
{
    public static string Format(long bytes)
    {
        if (bytes < 1024) return string.Create(CultureInfo.CurrentCulture, $"{bytes} {Loc.Get("Loc_UnitB")}");
        if (bytes < 1024 * 1024) return string.Create(CultureInfo.CurrentCulture, $"{bytes / 1024.0:F1} {Loc.Get("Loc_UnitKB")}");
        if (bytes < 1024L * 1024 * 1024) return string.Create(CultureInfo.CurrentCulture, $"{bytes / (1024.0 * 1024.0):F2} {Loc.Get("Loc_UnitMB")}");
        return string.Create(CultureInfo.CurrentCulture, $"{bytes / (1024.0 * 1024.0 * 1024.0):F2} {Loc.Get("Loc_UnitGB")}");
    }

    public static string ToSingleLine(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        return string.Join(", ", text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()));
    }
}