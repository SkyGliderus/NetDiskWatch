using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace NetDiskWatch;

public sealed class EtwMonitorService : IDisposable
{
    private const string SessionName = "NetDiskWatchLiveSession";

    private sealed class LiveProcessState
    {
        public int Pid { get; init; }
        public int ParentPid { get; set; }
        public string Name { get; set; } = "Unknown";
        public string KnownExePath { get; set; } = "";
        public string KnownUser { get; set; } = "";
        public string CommandLine { get; set; } = "";
        public AttributionResult? Attribution { get; set; }
        public DateTime LastActiveUtc { get; set; } = DateTime.UtcNow;

        public long DeltaDownloaded;
        public long DeltaWritten;
        public long Rolling5MinDownloaded;
        public DateTime RollingWindowStartUtc { get; set; } = DateTime.UtcNow;
        public DateTime LastLargeAlertUtc { get; set; } = DateTime.MinValue;

        public ConcurrentDictionary<(string Ip, string Proto), long> DeltaEndpointBytes { get; } = new();
        public ConcurrentDictionary<string, long> DeltaFiles { get; } = new(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<string, byte> DeltaBits { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private readonly DatabaseService _db;
    private readonly SettingsService _settings;
    private readonly ThreatFeedService _feeds;
    private readonly AttributionInspector _inspector = new();

    private readonly ConcurrentDictionary<int, LiveProcessState> _processes = new();
    private readonly ConcurrentDictionary<string, string> _ipToDomain = new();
    private readonly ConcurrentDictionary<string, byte> _ptrQueued = new();
    private readonly ConcurrentDictionary<string, DateTime> _alertCooldowns = new();

    private DateTime _lastBitsLogCheckUtc = DateTime.MinValue;
    private List<(string Title, string Url, string ProcessPath)> _cachedBitsLog = new();

    private TraceEventSession? _session;
    private CancellationTokenSource? _cts;
    private Task? _etwTask;
    private Task? _flushTask;

    public bool IsPaused { get; set; }
    public event EventHandler? BatchFlushed;
    public event EventHandler<ToastAlertEventArgs>? AlertTriggered;

    public EtwMonitorService(DatabaseService db, SettingsService settings, ThreatFeedService feeds)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(feeds);

        _db = db;
        _settings = settings;
        _feeds = feeds;
    }

    public void Start()
    {
        if (_cts != null) return;

        RefreshDnsCache();
        RunAutoMaintenanceIfDue();
        _ = UpdateFeedsIfDueAsync();

        _cts = new CancellationTokenSource();
        var token = _cts.Token;

        if (TraceEventSession.GetActiveSessionNames().Contains(SessionName))
        {
            using var oldSession = new TraceEventSession(SessionName, TraceEventSessionOptions.Attach);
            oldSession.Stop();
        }

        _session = new TraceEventSession(SessionName);
        _session.EnableKernelProvider(
            KernelTraceEventParser.Keywords.NetworkTCPIP |
            KernelTraceEventParser.Keywords.Process |
            KernelTraceEventParser.Keywords.FileIOInit |
            KernelTraceEventParser.Keywords.FileIO);

        _session.EnableProvider("Microsoft-Windows-DNS-Client", TraceEventLevel.Informational, ulong.MaxValue);
        _session.EnableProvider("Microsoft-Windows-Bits-Client", TraceEventLevel.Informational, ulong.MaxValue);

        var source = _session.Source;

        source.Kernel.ProcessDCStart += data =>
            UpdateProcess(data.ProcessID, data.ParentID, data.ImageFileName, data.CommandLine);

        source.Kernel.ProcessStart += data =>
            UpdateProcess(data.ProcessID, data.ParentID, data.ImageFileName, data.CommandLine);

        source.Kernel.TcpIpRecv += data => OnReceive(data.ProcessID, data.ProcessName, data.saddr, data.sport, data.daddr, data.dport, data.size, "TCP");
        source.Kernel.TcpIpRecvIPV6 += data => OnReceive(data.ProcessID, data.ProcessName, data.saddr, data.sport, data.daddr, data.dport, data.size, "TCP");
        source.Kernel.UdpIpRecv += data => OnReceive(data.ProcessID, data.ProcessName, data.saddr, data.sport, data.daddr, data.dport, data.size, "UDP");
        source.Kernel.UdpIpRecvIPV6 += data => OnReceive(data.ProcessID, data.ProcessName, data.saddr, data.sport, data.daddr, data.dport, data.size, "UDP");

        source.Kernel.FileIOWrite += data =>
        {
            if (IsPaused || data.IoSize <= 0 || data.ProcessID <= 4 || string.IsNullOrWhiteSpace(data.FileName))
                return;

            if (_processes.TryGetValue(data.ProcessID, out var proc))
            {
                if (_settings.IsExcluded(proc.Name, proc.Attribution?.ExePath ?? proc.KnownExePath))
                    return;

                proc.LastActiveUtc = DateTime.UtcNow;
                Interlocked.Add(ref proc.DeltaWritten, data.IoSize);
                proc.DeltaFiles.AddOrUpdate(data.FileName, data.IoSize, (_, old) => old + data.IoSize);
            }
        };

        source.Dynamic.All += data =>
        {
            if (data.ProviderName == "Microsoft-Windows-DNS-Client" && ((int)data.ID == 3008 || (int)data.ID == 3020))
            {
                var domain = data.PayloadByName("QueryName")?.ToString()?.Trim('.');
                var results = data.PayloadByName("QueryResults")?.ToString();

                if (!string.IsNullOrWhiteSpace(domain) && !string.IsNullOrWhiteSpace(results))
                {
                    foreach (var part in results.Split(';', StringSplitOptions.RemoveEmptyEntries))
                    {
                        foreach (var tokenStr in part.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                        {
                            if (IPAddress.TryParse(tokenStr.Trim(), out var ip) && IsPublicIp(ip))
                                _ipToDomain[ip.ToString()] = domain;
                        }
                    }
                }
            }
            else if (data.ProviderName == "Microsoft-Windows-Bits-Client")
            {
                var proc = _processes.GetOrAdd(data.ProcessID, id => new LiveProcessState { Pid = id, Name = "svchost.exe" });
                var url = data.PayloadByName("url")?.ToString();
                var title = data.PayloadByName("name")?.ToString() ?? data.PayloadByName("jobTitle")?.ToString();
                var procPath = data.PayloadByName("processPath")?.ToString();

                if (!string.IsNullOrWhiteSpace(url))
                    proc.DeltaBits.TryAdd(string.IsNullOrWhiteSpace(title) ? $"URL: {url}" : $"{title}: {url}", 0);
                if (!string.IsNullOrWhiteSpace(procPath))
                    proc.DeltaBits.TryAdd($"Заказчик: {procPath}", 0);
            }
        };

        _etwTask = Task.Run(() =>
        {
            try { source.Process(); }
            catch { }
        }, token);

        _flushTask = Task.Run(async () =>
        {
            int tick = 0;
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(15000, token).ConfigureAwait(false);
                    tick++;
                    if (tick % 4 == 0)
                        RefreshDnsCache();
                    if (tick % 40 == 0)
                        CleanupDeadProcesses();
                    if (tick % 240 == 0)
                    {
                        RunAutoMaintenanceIfDue();
                        _ = UpdateFeedsIfDueAsync();
                    }

                    FlushToDatabase();
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }, token);
    }

    public void Stop() => Dispose();

    public void Dispose()
    {
        try
        {
            if (_cts != null)
            {
                _cts.Cancel();
                _session?.Stop();
                FlushToDatabase();
                _etwTask?.Wait(1500);
                _flushTask?.Wait(1500);
            }
        }
        catch { }
        finally
        {
            if (_session != null)
            {
                _session.Dispose();
                _session = null;
            }
            if (_cts != null)
            {
                _cts.Dispose();
                _cts = null;
            }
        }
    }

    public void RefreshDnsCache()
    {
        var cached = _inspector.ReadWindowsDnsCache();
        foreach (var kv in cached)
            _ipToDomain.TryAdd(kv.Key, kv.Value);
    }

    private async Task UpdateFeedsIfDueAsync()
    {
        var last = _settings.Current.LastFeedsUpdateUtc;
        if (last.HasValue && (DateTime.UtcNow - last.Value).TotalHours < 24)
            return;

        try { await _feeds.UpdateAllFeedsAsync().ConfigureAwait(false); }
        catch { }
    }

    private void RunAutoMaintenanceIfDue()
    {
        var s = _settings.Current;
        if (!s.AutoCompressEnabled && !s.AutoDeleteEnabled) return;
        if (s.LastMaintenanceUtc.HasValue && (DateTime.UtcNow - s.LastMaintenanceUtc.Value).TotalHours < 24)
            return;

        try
        {
            _db.RunMaintenance(
                s.AutoCompressEnabled, s.CompressOlderThanDays,
                s.AutoDeleteEnabled, s.DeleteOlderThanDays);

            s.LastMaintenanceUtc = DateTime.UtcNow;
            _settings.Save();
        }
        catch { }
    }

    private void CleanupDeadProcesses()
    {
        var cutoff = DateTime.UtcNow.AddMinutes(-10);
        foreach (var kv in _processes)
        {
            if (kv.Value.LastActiveUtc < cutoff &&
                Interlocked.Read(ref kv.Value.DeltaDownloaded) == 0 &&
                !IsProcessAlive(kv.Key))
            {
                _processes.TryRemove(kv.Key, out _);
            }
        }

        if (_ptrQueued.Count > 10000) _ptrQueued.Clear();
        if (_ipToDomain.Count > 15000) _ipToDomain.Clear();
        if (_alertCooldowns.Count > 5000) _alertCooldowns.Clear();
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }

    private void UpdateProcess(int pid, int parentPid, string? imageName, string? commandLine)
    {
        if (pid <= 4) return;
        var proc = _processes.GetOrAdd(pid, id => new LiveProcessState { Pid = id });
        if (parentPid > 0) proc.ParentPid = parentPid;
        if (!string.IsNullOrWhiteSpace(imageName)) proc.Name = imageName;
        if (!string.IsNullOrWhiteSpace(commandLine)) proc.CommandLine = commandLine;
        if (string.IsNullOrWhiteSpace(proc.KnownExePath))
            proc.KnownExePath = AttributionInspector.GetFullProcessPath(pid);
        if (string.IsNullOrWhiteSpace(proc.KnownUser))
            proc.KnownUser = AttributionInspector.GetProcessUser(pid);
        proc.LastActiveUtc = DateTime.UtcNow;
    }

    private void OnReceive(int pid, string? processName, IPAddress? saddr, int sport, IPAddress? daddr, int dport, int size, string transport)
    {
        if (IsPaused || pid <= 4 || size <= 0) return;

        var remote = PickPublicEndpoint(saddr, sport, daddr, dport);
        if (remote == null) return;

        var proc = _processes.GetOrAdd(pid, id =>
        {
            var state = new LiveProcessState
            {
                Pid = id,
                KnownExePath = AttributionInspector.GetFullProcessPath(id),
                KnownUser = AttributionInspector.GetProcessUser(id)
            };
            if (!string.IsNullOrWhiteSpace(processName))
            {
                state.Name = processName;
            }
            else
            {
                try { state.Name = Process.GetProcessById(id).ProcessName; }
                catch { }
            }
            return state;
        });

        if (_settings.IsExcluded(proc.Name, proc.Attribution?.ExePath ?? proc.KnownExePath))
            return;

        proc.LastActiveUtc = DateTime.UtcNow;
        var protoLabel = FormatProtocol(transport, remote.Value.Port);
        Interlocked.Add(ref proc.DeltaDownloaded, size);

        var ipStr = remote.Value.Ip.ToString();
        proc.DeltaEndpointBytes.AddOrUpdate((ipStr, protoLabel), size, (_, old) => old + size);

        if (!_ipToDomain.ContainsKey(ipStr) && _ptrQueued.TryAdd(ipStr, 0))
            _ = ResolvePtrAsync(remote.Value.Ip, ipStr);
    }

    private async Task ResolvePtrAsync(IPAddress ip, string ipStr)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip).WaitAsync(TimeSpan.FromMilliseconds(800)).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(entry.HostName) && entry.HostName != ipStr)
                _ipToDomain.TryAdd(ipStr, entry.HostName);
        }
        catch { }
    }

    private void FlushToDatabase()
    {
        var nowUtc = DateTime.UtcNow;
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var minBytes = Math.Max(1024, _settings.Current.MinRecordBytes);
        var batch = new List<ActivityRecord>();

        foreach (var proc in _processes.Values)
        {
            var dl = Interlocked.Exchange(ref proc.DeltaDownloaded, 0);
            var wr = Interlocked.Exchange(ref proc.DeltaWritten, 0);

            if (dl < minBytes)
            {
                if (dl == 0 && wr == 0) continue;
                proc.DeltaEndpointBytes.Clear();
                proc.DeltaFiles.Clear();
                proc.DeltaBits.Clear();
                continue;
            }

            var endpointSnapshot = proc.DeltaEndpointBytes.ToArray();
            proc.DeltaEndpointBytes.Clear();

            var filesSnapshot = proc.DeltaFiles.ToArray();
            proc.DeltaFiles.Clear();

            var bitsSnapshot = proc.DeltaBits.Keys.ToList();
            proc.DeltaBits.Clear();

            proc.Attribution ??= _inspector.InspectProcess(
                proc.Pid,
                proc.ParentPid,
                proc.CommandLine,
                string.IsNullOrWhiteSpace(proc.KnownExePath) ? null : proc.KnownExePath,
                string.IsNullOrWhiteSpace(proc.KnownUser) ? null : proc.KnownUser);

            if (_settings.IsExcluded(proc.Name, proc.Attribution.ExePath))
                continue;

            var extraAttribution = new List<string>(proc.Attribution.Findings);
            var sourceType = proc.Attribution.PrimarySourceType;

            if (proc.Name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                proc.CommandLine.Contains("-s BITS", StringComparison.OrdinalIgnoreCase))
            {
                EnrichBitsAttribution(bitsSnapshot, extraAttribution, ref sourceType);
            }

            var endpointStats = new List<EndpointStat>();
            string highestColor = "";
            var threatHits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var kv in endpointSnapshot.OrderByDescending(x => x.Value).Take(25))
            {
                var ip = kv.Key.Ip;
                var host = _ipToDomain.TryGetValue(ip, out var dom) ? dom : "";
                var (tColor, tFeed) = _feeds.Match(ip, host);

                if (!string.IsNullOrEmpty(tColor))
                {
                    highestColor = ThreatColorPriority.PickHighest(highestColor, tColor);
                    var hostLabel = string.IsNullOrWhiteSpace(host) ? ip : $"{host} ({ip})";
                    threatHits.Add($"[{tFeed}] {hostLabel}");

                    TriggerThreatToastIfNeeded(proc.Name, hostLabel, tFeed, tColor);
                }

                endpointStats.Add(new EndpointStat
                {
                    Ip = ip,
                    Host = host,
                    Protocol = kv.Key.Proto,
                    Bytes = kv.Value,
                    ThreatColor = tColor,
                    ThreatFeed = tFeed
                });
            }

            CheckLargeBackgroundDownloadAlert(proc, dl, nowUtc);

            var protocolsList = endpointStats
                .Select(e => e.Protocol)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (bitsSnapshot.Count > 0 && !protocolsList.Contains("BITS"))
                protocolsList.Add("BITS");

            var endpointsText = string.Join("\n", endpointStats.Take(10).Select(e => e.DisplayHost));
            var topFiles = filesSnapshot
                .OrderByDescending(kv => kv.Value)
                .Take(12)
                .Select(kv => $"{kv.Key} ({ByteFormatter.Format(kv.Value)})");

            batch.Add(new ActivityRecord
            {
                TimestampUnix = nowUnix,
                Pid = proc.Pid,
                ProcessName = proc.Name,
                ExePath = proc.Attribution.ExePath,
                Publisher = proc.Attribution.Publisher,
                CommandLine = proc.CommandLine,
                ParentInfo = proc.Attribution.ParentInfo,
                ProcessUser = proc.Attribution.ProcessUser,
                SourceType = sourceType,
                AttributionDetails = string.Join("\n", extraAttribution.Distinct()),
                BytesDownloaded = dl,
                BytesWritten = wr,
                Endpoints = endpointsText,
                EndpointsJson = EndpointSerializer.Serialize(endpointStats),
                Protocols = string.Join(", ", protocolsList.Take(4)),
                WrittenFiles = string.Join("\n", topFiles),
                BitsInfo = string.Join("\n", bitsSnapshot.Distinct().Take(8)),
                SliceCount = 1,
                ThreatColor = highestColor,
                ThreatDetails = string.Join("\n", threatHits)
            });
        }

        if (batch.Count > 0)
            _db.InsertBatch(batch);

        BatchFlushed?.Invoke(this, EventArgs.Empty);
    }

    private void EnrichBitsAttribution(List<string> bitsSnapshot, List<string> findings, ref string sourceType)
    {
        var recentBits = ReadRecentBitsEvents();
        foreach (var item in recentBits.Take(3))
        {
            if (!string.IsNullOrWhiteSpace(item.Url))
            {
                var label = string.IsNullOrWhiteSpace(item.Title) ? $"URL: {item.Url}" : $"{item.Title}: {item.Url}";
                if (!bitsSnapshot.Contains(label))
                    bitsSnapshot.Add(label);
            }
            if (!string.IsNullOrWhiteSpace(item.ProcessPath))
            {
                var ownerLine = $"Заказчик: {item.ProcessPath}";
                if (!bitsSnapshot.Contains(ownerLine))
                    bitsSnapshot.Add(ownerLine);

                var clientAttr = _inspector.InspectProcess(0, 0, null, item.ProcessPath);
                foreach (var f in clientAttr.Findings)
                {
                    if (!f.StartsWith("[ИСТОЧНИК]", StringComparison.Ordinal))
                    {
                        findings.Add($"[BITS-Заказчик] {f}");
                        if (f.StartsWith("[ПЛАНИРОВЩИК]", StringComparison.Ordinal))
                            sourceType = "Планировщик";
                    }
                }
            }
        }
    }

    private List<(string Title, string Url, string ProcessPath)> ReadRecentBitsEvents()
    {
        if ((DateTime.UtcNow - _lastBitsLogCheckUtc).TotalSeconds < 30)
            return _cachedBitsLog;

        _lastBitsLogCheckUtc = DateTime.UtcNow;
        var list = new List<(string Title, string Url, string ProcessPath)>();

        try
        {
            var psi = new ProcessStartInfo("wevtutil.exe")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("qe");
            psi.ArgumentList.Add("Microsoft-Windows-Bits-Client/Operational");
            psi.ArgumentList.Add("/c:12");
            psi.ArgumentList.Add("/rd:true");
            psi.ArgumentList.Add("/f:xml");

            using var p = Process.Start(psi);
            if (p == null) return _cachedBitsLog;

            var xmlText = p.StandardOutput.ReadToEnd();
            p.WaitForExit(1500);

            if (string.IsNullOrWhiteSpace(xmlText)) return _cachedBitsLog;

            var doc = XDocument.Parse($"<Events>{xmlText}</Events>");
            foreach (var ev in doc.Descendants().Where(e => e.Name.LocalName == "Event"))
            {
                string title = "", url = "", procPath = "";
                foreach (var data in ev.Descendants().Where(e => e.Name.LocalName == "Data"))
                {
                    var name = data.Attribute("Name")?.Value;
                    if (name == "jobTitle" || name == "name") title = data.Value;
                    else if (name == "url") url = data.Value;
                    else if (name == "processPath") procPath = data.Value;
                }

                if (!string.IsNullOrWhiteSpace(url) || !string.IsNullOrWhiteSpace(procPath))
                    list.Add((title, url, procPath));
            }
        }
        catch { }

        _cachedBitsLog = list;
        return list;
    }

    private void TriggerThreatToastIfNeeded(string processName, string hostLabel, string feedName, string color)
    {
        if (!_settings.Current.ThreatAlertsEnabled) return;

        var key = $"THREAT|{processName}|{hostLabel}";
        if (_alertCooldowns.TryGetValue(key, out var last) && (DateTime.UtcNow - last).TotalMinutes < 5)
            return;

        _alertCooldowns[key] = DateTime.UtcNow;

        var title = color == "Yellow"
            ? Loc.Get("Loc_ToastTelemetry")
            : Loc.Get("Loc_ToastThreat");

        var msg = Loc.IsRussian
            ? $"Программа: {processName}\nАдрес: {hostLabel}\nБаза: {feedName}"
            : $"App: {processName}\nAddress: {hostLabel}\nFeed: {feedName}";

        AlertTriggered?.Invoke(this, new ToastAlertEventArgs
        {
            Title = title,
            Message = msg,
            ColorType = color
        });
    }

    private void CheckLargeBackgroundDownloadAlert(LiveProcessState proc, long addedBytes, DateTime nowUtc)
    {
        var s = _settings.Current;
        if (!s.LargeDownloadAlertEnabled || s.LargeDownloadAlertMb <= 0) return;

        if (_settings.IsBrowser(proc.Name, proc.Attribution?.Publisher, proc.Attribution?.ExePath))
            return;

        if ((nowUtc - proc.RollingWindowStartUtc).TotalMinutes > 5)
        {
            proc.RollingWindowStartUtc = nowUtc;
            proc.Rolling5MinDownloaded = 0;
        }

        proc.Rolling5MinDownloaded += addedBytes;
        long thresholdBytes = s.LargeDownloadAlertMb * 1024L * 1024L;

        if (proc.Rolling5MinDownloaded >= thresholdBytes &&
            (nowUtc - proc.LastLargeAlertUtc).TotalMinutes >= 10)
        {
            proc.LastLargeAlertUtc = nowUtc;
            AlertTriggered?.Invoke(this, new ToastAlertEventArgs
            {
                Title = Loc.Get("Loc_ToastLargeTitle"),
                Message = Loc.Format("Loc_ToastLargeMsg", proc.Name, ByteFormatter.Format(proc.Rolling5MinDownloaded)),
                ColorType = "Info"
            });
        }
    }

    private static string FormatProtocol(string transport, int port) => (transport, port) switch
    {
        ("TCP", 443) => "HTTPS (TCP:443)",
        ("TCP", 80) => "HTTP (TCP:80)",
        ("UDP", 443) => "QUIC (UDP:443)",
        _ when port > 0 => $"{transport}:{port}",
        _ => transport
    };

    private static (IPAddress Ip, int Port)? PickPublicEndpoint(IPAddress? saddr, int sport, IPAddress? daddr, int dport)
    {
        if (saddr != null && IsPublicIp(saddr)) return (saddr, sport);
        if (daddr != null && IsPublicIp(daddr)) return (daddr, dport);
        return null;
    }

    private static bool IsPublicIp(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return false;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0 || b[0] == 10 || b[0] >= 224) return false;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
            if (b[0] == 192 && b[1] == 168) return false;
            if (b[0] == 169 && b[1] == 254) return false;
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal)
                return false;
            byte[] b = ip.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC) return false;
            return true;
        }

        return false;
    }
}