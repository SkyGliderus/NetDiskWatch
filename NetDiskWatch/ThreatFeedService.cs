using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace NetDiskWatch;

public sealed class ThreatFeedService
{
    private sealed record CidrRule(uint Network, uint Mask, byte FeedIndex);
    private sealed record FeedMeta(string Name, string Color);

    private readonly SettingsService _settings;
    private readonly string _cacheDir;
    private readonly object _sync = new();

    private List<FeedMeta> _feedMetas = new();
    private Dictionary<ulong, byte> _domainHashes = new();
    private Dictionary<string, byte> _ips = new(StringComparer.OrdinalIgnoreCase);
    private List<CidrRule> _cidrs = new();

    public int LoadedDomainsCount { get; private set; }
    public int LoadedIpsCount { get; private set; }

    public ThreatFeedService(SettingsService settings, string? customCacheDir = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        _settings = settings;
        _cacheDir = string.IsNullOrWhiteSpace(customCacheDir)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetDiskWatch", "feeds")
            : customCacheDir;
        Directory.CreateDirectory(_cacheDir);
        ReloadFromCache();
    }

    public async Task<(int Success, int Failed)> UpdateAllFeedsAsync()
    {
        int ok = 0;
        int fail = 0;

        using var handler = new HttpClientHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = true,
            CheckCertificateRevocationList = true
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetDiskWatch/1.0");

        foreach (var feed in _settings.Current.ThreatFeeds)
        {
            if (!feed.Enabled)
            {
                feed.LastStatus = "Откл";
                continue;
            }

            try
            {
                var cacheFile = GetCacheFilePath(feed.Url);
                if (File.Exists(feed.Url))
                {
                    File.Copy(feed.Url, cacheFile, overwrite: true);
                    feed.LastStatus = "Локальный OK";
                    ok++;
                    continue;
                }

                if (!Uri.TryCreate(feed.Url, UriKind.Absolute, out var feedUri))
                {
                    feed.LastStatus = "Неверный URL";
                    fail++;
                    continue;
                }

                using var resp = await http.GetAsync(feedUri).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    feed.LastStatus = string.Create(CultureInfo.InvariantCulture, $"HTTP {(int)resp.StatusCode}");
                    fail++;
                    continue;
                }

                await using (var netStream = await resp.Content.ReadAsStreamAsync().ConfigureAwait(false))
                await using (var fs = File.Create(cacheFile))
                {
                    await netStream.CopyToAsync(fs).ConfigureAwait(false);
                }

                feed.LastStatus = "Скачано";
                ok++;
            }
            catch (TaskCanceledException)
            {
                feed.LastStatus = "Таймаут";
                fail++;
            }
            catch (Exception ex)
            {
                feed.LastStatus = $"Ошибка: {ex.Message}";
                fail++;
            }
        }

        _settings.Current.LastFeedsUpdateUtc = DateTime.UtcNow;
        ReloadFromCache();
        _settings.Save();
        return (ok, fail);
    }

    public void ReloadFromCache()
    {
        var metas = new List<FeedMeta>();
        var domainHashes = new Dictionary<ulong, byte>();
        var ips = new Dictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        var cidrs = new List<CidrRule>();

        var feeds = _settings.Current.ThreatFeeds
            .OrderByDescending(f => ThreatColorPriority.Rank(f.Color))
            .ToList();

        foreach (var feed in feeds)
        {
            if (!feed.Enabled)
            {
                feed.LastStatus = "Откл";
                continue;
            }

            if (metas.Count >= 250) break;

            var path = File.Exists(feed.Url) ? feed.Url : GetCacheFilePath(feed.Url);
            if (!File.Exists(path))
            {
                if (string.IsNullOrWhiteSpace(feed.LastStatus) || feed.LastStatus == "Откл")
                    feed.LastStatus = "Не скачан";
                continue;
            }

            byte feedIdx = (byte)metas.Count;
            metas.Add(new FeedMeta(feed.Name, feed.Color));

            int addedFromThisFeed = 0;
            try
            {
                using var reader = new StreamReader(path, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 65536);
                string? rawLine;
                while ((rawLine = reader.ReadLine()) != null)
                {
                    if (ParseLine(rawLine.AsSpan(), feedIdx, domainHashes, ips, cidrs))
                        addedFromThisFeed++;
                }

                if (addedFromThisFeed > 0 || string.IsNullOrWhiteSpace(feed.LastStatus) || feed.LastStatus == "Скачано" || feed.LastStatus == "Откл")
                    feed.LastStatus = string.Create(CultureInfo.CurrentCulture, $"OK: {addedFromThisFeed:N0}");
            }
            catch
            {
                feed.LastStatus = "Ошибка чтения";
            }
        }

        domainHashes.TrimExcess();
        ips.TrimExcess();
        cidrs.TrimExcess();

        lock (_sync)
        {
            _feedMetas = metas;
            _domainHashes = domainHashes;
            _ips = ips;
            _cidrs = cidrs;
            LoadedDomainsCount = domainHashes.Count;
            LoadedIpsCount = ips.Count + cidrs.Count;
        }

        GC.Collect(2, GCCollectionMode.Aggressive, blocking: true, compacting: true);
    }

    public (string Color, string FeedName) Match(string? ip, string? host)
    {
        List<FeedMeta> metas;
        Dictionary<ulong, byte> domainHashes;
        Dictionary<string, byte> ips;
        List<CidrRule> cidrs;

        lock (_sync)
        {
            metas = _feedMetas;
            domainHashes = _domainHashes;
            ips = _ips;
            cidrs = _cidrs;
        }

        if (metas.Count == 0) return ("", "");

        string bestColor = "";
        string bestFeed = "";

        void Consider(byte idx)
        {
            if (idx >= metas.Count) return;
            var meta = metas[idx];
            if (ThreatColorPriority.Rank(meta.Color) > ThreatColorPriority.Rank(bestColor))
            {
                bestColor = meta.Color;
                bestFeed = meta.Name;
            }
        }

        if (!string.IsNullOrWhiteSpace(ip))
        {
            if (ips.TryGetValue(ip, out byte ipFeedIdx))
                Consider(ipFeedIdx);

            if (cidrs.Count > 0 && IPAddress.TryParse(ip, out var addr))
            {
                if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
                if (addr.AddressFamily == AddressFamily.InterNetwork)
                {
                    uint ipInt = ToUInt32(addr);
                    foreach (var rule in cidrs)
                    {
                        if ((ipInt & rule.Mask) == rule.Network)
                        {
                            Consider(rule.FeedIndex);
                            break;
                        }
                    }
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(host) && !IPAddress.TryParse(host, out _))
        {
            ReadOnlySpan<char> current = host.AsSpan().Trim().Trim('.');
            while (!current.IsEmpty)
            {
                ulong hash = ComputeFnv1a64Lower(current);
                if (domainHashes.TryGetValue(hash, out byte domFeedIdx))
                {
                    Consider(domFeedIdx);
                    break;
                }

                int dotIdx = current.IndexOf('.');
                if (dotIdx < 0) break;
                var parent = current[(dotIdx + 1)..];
                if (!parent.Contains('.')) break;
                current = parent;
            }
        }

        return (bestColor, bestFeed);
    }

    private static bool ParseLine(
        ReadOnlySpan<char> rawLine,
        byte feedIdx,
        Dictionary<ulong, byte> domainHashes,
        Dictionary<string, byte> ips,
        List<CidrRule> cidrs)
    {
        var line = rawLine.Trim();
        if (line.IsEmpty || line[0] == '#' || line[0] == '!' || line[0] == ';')
            return false;

        int commentIdx = line.IndexOfAny('#', ';');
        if (commentIdx > 0)
            line = line[..commentIdx].Trim();

        if (line.IsEmpty) return false;

        if (line.StartsWith("||"))
            line = line[2..].TrimEnd(['^', '/']);

        int sepIdx = line.IndexOfAny(' ', '\t');
        ReadOnlySpan<char> token;
        if (sepIdx > 0)
        {
            var first = line[..sepIdx];
            if (first.Equals("0.0.0.0", StringComparison.Ordinal) ||
                first.Equals("127.0.0.1", StringComparison.Ordinal) ||
                first.Equals("::1", StringComparison.Ordinal))
            {
                var rest = line[(sepIdx + 1)..].TrimStart([' ', '\t']);
                int nextSep = rest.IndexOfAny(' ', '\t');
                token = (nextSep > 0 ? rest[..nextSep] : rest).Trim('.');
                if (token.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("localhost.localdomain", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("0.0.0.0", StringComparison.Ordinal))
                    return false;
            }
            else
            {
                token = first.Trim('.');
            }
        }
        else
        {
            token = line.Trim('.');
        }

        if (token.IsEmpty) return false;

        int slashIdx = token.IndexOf('/');
        if (slashIdx > 0 &&
            IPAddress.TryParse(token[..slashIdx], out var netIp) &&
            netIp.AddressFamily == AddressFamily.InterNetwork &&
            int.TryParse(token[(slashIdx + 1)..], out int prefix) &&
            prefix >= 8 && prefix <= 32)
        {
            uint mask = uint.MaxValue << (32 - prefix);
            uint network = ToUInt32(netIp) & mask;
            cidrs.Add(new CidrRule(network, mask, feedIdx));
            return true;
        }

        if (IPAddress.TryParse(token, out var singleIp))
        {
            if (!IPAddress.IsLoopback(singleIp))
            {
                ips.TryAdd(singleIp.ToString(), feedIdx);
                return true;
            }
            return false;
        }

        if (token.Contains('.') && !token.Contains('/'))
        {
            ulong hash = ComputeFnv1a64Lower(token);
            domainHashes.TryAdd(hash, feedIdx);
            return true;
        }

        return false;
    }

    private static ulong ComputeFnv1a64Lower(ReadOnlySpan<char> text)
    {
        const ulong offsetBasis = 14695981039346656037UL;
        const ulong prime = 1099511628211UL;
        ulong hash = offsetBasis;

        for (int i = 0; i < text.Length; i++)
        {
            char c = char.ToLowerInvariant(text[i]);
            hash ^= (byte)c;
            hash *= prime;
            hash ^= (byte)(c >> 8);
            hash *= prime;
        }
        return hash;
    }

    private static uint ToUInt32(IPAddress ipv4)
    {
        byte[] b = ipv4.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    private string GetCacheFilePath(string url)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(url)))[..12];
        return Path.Combine(_cacheDir, $"feed_{hash}.txt");
    }
}