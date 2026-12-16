using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.Data.Sqlite;
using Xunit;

namespace NetDiskWatch.Tests;

public sealed class ThreatFeedServiceTests : IDisposable
{
    private readonly string _tempDir;

    public ThreatFeedServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "ndw_test_feeds_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void Match_ParsesHostsAdBlockDomainsIpAndCidr_AndIgnoresLocalhost()
    {
        var feedFile = Path.Combine(_tempDir, "mixed_feed.txt");
        File.WriteAllText(feedFile, """
            # Comment line
            ; Another comment
            127.0.0.1 localhost
            0.0.0.0 tracker.example.com
            ||ads.evil.org^
            badsite.net
            198.51.100.42
            203.0.113.0/24 ; Spamhaus style comment
            """);

        var settings = new SettingsService(Path.Combine(_tempDir, "cfg"));
        settings.Current.ThreatFeeds =
        [
            new ThreatFeedConfig { Name = "TestFeed", Url = feedFile, Enabled = true, Color = "Red" }
        ];

        var service = new ThreatFeedService(settings, Path.Combine(_tempDir, "cache"));

        Assert.Equal(("Red", "TestFeed"), service.Match(null, "tracker.example.com"));
        Assert.Equal(("Red", "TestFeed"), service.Match(null, "sub.ads.evil.org"));
        Assert.Equal(("Red", "TestFeed"), service.Match(null, "a.b.badsite.net"));
        Assert.Equal(("", ""), service.Match(null, "localhost"));
        Assert.Equal(("", ""), service.Match(null, "example.com"));
        Assert.Equal(("Red", "TestFeed"), service.Match("198.51.100.42", null));
        Assert.Equal(("Red", "TestFeed"), service.Match("203.0.113.77", null));
        Assert.Equal(("", ""), service.Match("203.0.114.77", null));
    }

    [Fact]
    public void Match_PicksHighestPriorityColor_WhenMultipleFeedsContainSameDomain()
    {
        var yellowFile = Path.Combine(_tempDir, "yellow.txt");
        var redFile = Path.Combine(_tempDir, "red.txt");
        File.WriteAllText(yellowFile, "dual.example.net\n");
        File.WriteAllText(redFile, "dual.example.net\n");

        var settings = new SettingsService(Path.Combine(_tempDir, "cfg2"));
        settings.Current.ThreatFeeds =
        [
            new ThreatFeedConfig { Name = "Telemetry", Url = yellowFile, Enabled = true, Color = "Yellow" },
            new ThreatFeedConfig { Name = "Malware", Url = redFile, Enabled = true, Color = "Red" }
        ];

        var service = new ThreatFeedService(settings, Path.Combine(_tempDir, "cache2"));
        var (color, feed) = service.Match(null, "sub.dual.example.net");

        Assert.Equal("Red", color);
        Assert.Equal("Malware", feed);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}

public sealed class SettingsServiceTests : IDisposable
{
    private readonly string _tempDir;

    public SettingsServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "ndw_test_cfg_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void Load_RecoversDefaults_WhenSettingsJsonIsCorrupted()
    {
        File.WriteAllText(Path.Combine(_tempDir, "settings.json"), "{ invalid json !!!");

        var service = new SettingsService(_tempDir);

        Assert.NotEmpty(service.Current.BrowserProcesses);
        Assert.NotEmpty(service.Current.ThreatFeeds);
        Assert.Equal(16 * 1024, service.Current.MinRecordBytes);
    }

    [Fact]
    public void IsBrowser_HandlesRulesWithoutExe_AndVendorHint()
    {
        var service = new SettingsService(_tempDir);

        Assert.True(service.IsBrowser("chrome.exe"));
        Assert.True(service.IsBrowser("chrome"));
        Assert.True(service.IsBrowser("browser.exe", "YANDEX LLC", @"C:\Program Files\Yandex\browser.exe"));
        Assert.False(service.IsBrowser("browser.exe", "Other Corp", @"C:\Tools\browser.exe"));
        Assert.False(service.IsBrowser("svchost.exe"));
    }

    [Fact]
    public void IsExcluded_MatchesProcessNameAndFullPath_CaseInsensitive()
    {
        var service = new SettingsService(_tempDir);
        service.AddExclusion("Steam.exe");
        service.AddExclusion(@"C:\Temp\updater.exe");

        Assert.True(service.IsExcluded("steam.exe"));
        Assert.True(service.IsExcluded("steam"));
        Assert.False(service.IsExcluded("chrome.exe"));
        Assert.True(service.IsExcluded("updater.exe", @"C:\Temp\updater.exe"));
        Assert.False(service.IsExcluded("updater.exe", @"C:\Other\updater.exe"));
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}

public sealed class DatabaseServiceTests : IDisposable
{
    private readonly string _tempDir;

    public DatabaseServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "ndw_test_db_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void GetRecords_FiltersBySearchAndHideBrowsers()
    {
        var settings = new SettingsService(Path.Combine(_tempDir, "cfg"));
        var db = new DatabaseService(_tempDir);
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        db.InsertBatch(
        [
            new ActivityRecord { TimestampUnix = nowUnix, Pid = 1, ProcessName = "chrome.exe", Publisher = "Google", BytesDownloaded = 200_000 },
            new ActivityRecord { TimestampUnix = nowUnix, Pid = 2, ProcessName = "browser.exe", Publisher = "YANDEX LLC", BytesDownloaded = 300_000 },
            new ActivityRecord { TimestampUnix = nowUnix, Pid = 3, ProcessName = "svchost.exe", CommandLine = "svchost -s BITS", SourceType = "Служба", BytesDownloaded = 500_000 }
        ]);

        var noBrowsers = db.GetRecords(DateTime.Now.AddHours(-1), DateTime.Now.AddHours(1), hideBrowsers: true, isBrowserPredicate: settings.IsBrowser);
        Assert.Single(noBrowsers);
        Assert.Equal("svchost.exe", noBrowsers[0].ProcessName);

        var searchHits = db.GetRecords(DateTime.Now.AddHours(-1), DateTime.Now.AddHours(1), searchText: "YANDEX");
        Assert.Single(searchHits);
        Assert.Equal("browser.exe", searchHits[0].ProcessName);
    }

    [Fact]
    public void BuildSummaries_AggregatesBytes_AndPicksBestSourceAndColor()
    {
        var db = new DatabaseService(_tempDir);
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        db.InsertBatch(
        [
            new ActivityRecord { TimestampUnix = nowUnix - 10, Pid = 10, ProcessName = "upd.exe", ExePath = @"C:\App\upd.exe", SourceType = "Вручную", ThreatColor = "Yellow", BytesDownloaded = 400_000 },
            new ActivityRecord { TimestampUnix = nowUnix, Pid = 11, ProcessName = "upd.exe", ExePath = @"C:\App\upd.exe", SourceType = "Планировщик", ThreatColor = "Red", BytesDownloaded = 800_000 }
        ]);

        var records = db.GetRecords(DateTime.Now.AddHours(-1), DateTime.Now.AddHours(1));
        var summaries = db.BuildSummaries(records, minTotalBytes: 1_000_000);

        Assert.Single(summaries);
        Assert.Equal(1_200_000, summaries[0].TotalDownloaded);
        Assert.Equal(2, summaries[0].EventsCount);
        Assert.Equal("Планировщик", summaries[0].SourceType);
        Assert.Equal("Red", summaries[0].ThreatColor);
    }

    [Fact]
    public void RunMaintenance_CompressesOldRecordsByHour_AndDeletesExpired()
    {
        var db = new DatabaseService(_tempDir);
        var tenDaysAgoHour = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-10).AddHours(14)).ToUnixTimeSeconds();
        var hundredDaysAgo = DateTimeOffset.UtcNow.AddDays(-100).ToUnixTimeSeconds();
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        db.InsertBatch(
        [
            new ActivityRecord { TimestampUnix = tenDaysAgoHour + 60, Pid = 1, ProcessName = "app.exe", ExePath = @"C:\app.exe", BytesDownloaded = 100_000 },
            new ActivityRecord { TimestampUnix = tenDaysAgoHour + 120, Pid = 1, ProcessName = "app.exe", ExePath = @"C:\app.exe", BytesDownloaded = 250_000 },
            new ActivityRecord { TimestampUnix = hundredDaysAgo, Pid = 2, ProcessName = "old.exe", ExePath = @"C:\old.exe", BytesDownloaded = 500_000 },
            new ActivityRecord { TimestampUnix = nowUnix, Pid = 3, ProcessName = "new.exe", ExePath = @"C:\new.exe", BytesDownloaded = 700_000 }
        ]);

        var (deleted, compFrom, compTo) = db.RunMaintenance(doCompress: true, compressOlderThanDays: 7, doDelete: true, deleteOlderThanDays: 90);

        Assert.Equal(1, deleted);
        Assert.Equal(2, compFrom);
        Assert.Equal(1, compTo);

        var (count, _, _) = db.GetStats();
        Assert.Equal(2, count);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}

public sealed class AttributionAndParsingTests
{
    [Fact]
    public void ParseTargets_ExtractsServiceTaskAndAutorun()
    {
        var raw = """
            [СЛУЖБА] BITS (Background Intelligent Transfer) | Тип запуска: Manual | Реестр: HKLM\SYSTEM\CurrentControlSet\Services\BITS
            [BITS-Заказчик] [ПЛАНИРОВЩИК] \MicrosoftEdgeUpdate (Вкл, триггер: Daily) -> C:\Program Files\EdgeUpdate.exe
            [АВТОЗАГРУЗКА] HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run -> "MyApp"
            """;

        var targets = SourceControlWindow.ParseTargets(raw);

        Assert.Equal(3, targets.Count);
        Assert.Contains(targets, t => t.Kind == SourceTargetKind.Service && t.Id == "BITS");
        Assert.Contains(targets, t => t.Kind == SourceTargetKind.Task && t.Id == @"\MicrosoftEdgeUpdate");
        Assert.Contains(targets, t => t.Kind == SourceTargetKind.Autorun && t.Id == @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" && t.Extra == "MyApp");
    }

    [Fact]
    public void AttributionFormatter_TranslatesTokensToEnglish_WhenNotRussian()
    {
        Loc.ApplyLanguage("en");

        var manual = AttributionFormatter.Localize(AttributionFormatter.LegacyManualMarker);
        Assert.Equal("Manual / internal launch (no service, scheduled task, or autorun found)", manual);

        var sched = AttributionFormatter.Localize("[ПЛАНИРОВЩИК] \\TestTask (Вкл, триггер: Daily)");
        Assert.Equal("[SCHEDULER] \\TestTask (Enabled, trigger: Daily)", sched);
    }

    [Fact]
    public void EndpointSerializer_RoundTripsJson_AndFallsBackForLegacyRows()
    {
        var list = new List<EndpointStat>
        {
            new() { Host = "example.com", Ip = "93.184.216.34", Protocol = "HTTPS (TCP:443)", Bytes = 1024, ThreatColor = "Yellow", ThreatFeed = "Test" }
        };

        var json = EndpointSerializer.Serialize(list);
        var restored = EndpointSerializer.Deserialize(json);

        Assert.Single(restored);
        Assert.Equal("example.com (93.184.216.34)", restored[0].DisplayHost);
        Assert.Equal("Yellow", restored[0].ThreatColor);

        var legacy = EndpointSerializer.Deserialize("", "204.79.197.222\nexample.org");
        Assert.Equal(2, legacy.Count);
        Assert.Equal("v1", legacy[0].Protocol);
    }
}