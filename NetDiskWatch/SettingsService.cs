using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace NetDiskWatch;

public sealed class SettingsService
{
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };
    private readonly object _sync = new();

    public string SettingsPath { get; }
    public AppSettings Current { get; private set; }

    public SettingsService(string? customDirectory = null)
    {
        var folder = string.IsNullOrWhiteSpace(customDirectory)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetDiskWatch")
            : customDirectory;
        Directory.CreateDirectory(folder);
        SettingsPath = Path.Combine(folder, "settings.json");
        Current = Load();
    }

    public AppSettings Load()
    {
        lock (_sync)
        {
            try
            {
                if (File.Exists(SettingsPath))
                {
                    var json = File.ReadAllText(SettingsPath);
                    var loaded = JsonSerializer.Deserialize<AppSettings>(json);
                    if (loaded != null)
                    {
                        bool migrated = false;
                        loaded.ExcludedProcesses ??= new List<string>();

                        if (loaded.ThreatFeeds == null || loaded.ThreatFeeds.Count == 0)
                        {
                            loaded.ThreatFeeds = AppSettings.CreateDefaultFeeds();
                            migrated = true;
                        }
                        if (loaded.BrowserProcesses == null || loaded.BrowserProcesses.Count == 0)
                        {
                            loaded.BrowserProcesses = AppSettings.CreateDefaultBrowsers();
                            migrated = true;
                        }

                        if (migrated)
                            SaveInternal(loaded);

                        return loaded;
                    }
                }
            }
            catch { }

            var defaults = new AppSettings();
            SaveInternal(defaults);
            return defaults;
        }
    }

    public void Save()
    {
        lock (_sync)
        {
            SaveInternal(Current);
        }
    }

    public bool IsBrowser(string? processName, string? publisher = null, string? exePath = null)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        var procBase = Path.GetFileNameWithoutExtension(processName);

        lock (_sync)
        {
            foreach (var rule in Current.BrowserProcesses)
            {
                if (string.IsNullOrWhiteSpace(rule)) continue;
                var parts = rule.Split('|', 2, StringSplitOptions.TrimEntries);
                var ruleBase = Path.GetFileNameWithoutExtension(parts[0]);

                if (!procBase.Equals(ruleBase, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (parts.Length == 1 || string.IsNullOrWhiteSpace(parts[1]))
                    return true;

                var hint = parts[1];
                if ((publisher?.Contains(hint, StringComparison.OrdinalIgnoreCase) ?? false) ||
                    (exePath?.Contains(hint, StringComparison.OrdinalIgnoreCase) ?? false))
                    return true;
            }
            return false;
        }
    }

    public bool IsExcluded(string? processName, string? exePath = null)
    {
        lock (_sync)
        {
            if (Current.ExcludedProcesses.Count == 0) return false;

            var nameOnly = string.IsNullOrWhiteSpace(processName) ? "" : Path.GetFileName(processName);
            var nameBase = string.IsNullOrWhiteSpace(processName) ? "" : Path.GetFileNameWithoutExtension(processName);
            var exeName = string.IsNullOrWhiteSpace(exePath) ? "" : Path.GetFileName(exePath);

            foreach (var item in Current.ExcludedProcesses)
            {
                if (string.IsNullOrWhiteSpace(item)) continue;
                var rule = item.Trim();

                if (!string.IsNullOrWhiteSpace(nameOnly) && nameOnly.Equals(rule, StringComparison.OrdinalIgnoreCase))
                    return true;
                if (!string.IsNullOrWhiteSpace(nameBase) &&
                    nameBase.Equals(Path.GetFileNameWithoutExtension(rule), StringComparison.OrdinalIgnoreCase) &&
                    !rule.Contains('\\', StringComparison.Ordinal))
                    return true;
                if (!string.IsNullOrWhiteSpace(exeName) && exeName.Equals(rule, StringComparison.OrdinalIgnoreCase))
                    return true;
                if (!string.IsNullOrWhiteSpace(exePath) && exePath.Equals(rule, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
    }

    public bool AddExclusion(string processOrPath)
    {
        if (string.IsNullOrWhiteSpace(processOrPath)) return false;
        var clean = processOrPath.Trim();

        lock (_sync)
        {
            if (Current.ExcludedProcesses.Any(x => x.Equals(clean, StringComparison.OrdinalIgnoreCase)))
                return false;

            Current.ExcludedProcesses.Add(clean);
            SaveInternal(Current);
            return true;
        }
    }

    private void SaveInternal(AppSettings settings)
    {
        try
        {
            var json = JsonSerializer.Serialize(settings, JsonOpts);
            File.WriteAllText(SettingsPath, json);
        }
        catch { }
    }
}