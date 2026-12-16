using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace NetDiskWatch;

public sealed partial class MainWindow : Window, IDisposable
{
    private readonly Forms.NotifyIcon _trayIcon;
    private readonly Forms.ContextMenuStrip _trayMenu;
    private readonly Forms.ToolStripMenuItem _trayOpenItem;
    private readonly Forms.ToolStripMenuItem _trayPauseItem;
    private readonly Forms.ToolStripMenuItem _trayExitItem;
    private readonly Forms.ToolStripSeparator _traySeparator;
    private readonly DatabaseService _db;
    private readonly SettingsService _settings;
    private readonly ThreatFeedService _feeds;
    private readonly EtwMonitorService _monitor;
    private readonly Dictionary<string, string> _sha256Cache = new(StringComparer.OrdinalIgnoreCase);
    private RegisteredWaitHandle? _wakeRegistration;

    private bool _isInitialized;
    private bool _isExiting;
    private bool _isDisposed;
    private bool _suppressSelectionUpdate;
    private string? _lastDetailSignature;
    private HistogramBucket? _selectedBucket;
    private List<SourceTarget> _currentTargets = new();

    public MainWindow()
    {
        InitializeComponent();
        ThemeHelper.ApplyWindowIcon(this);

        _settings = new SettingsService();
        _db = new DatabaseService();
        _feeds = new ThreatFeedService(_settings);
        _monitor = new EtwMonitorService(_db, _settings, _feeds);

        _monitor.BatchFlushed += (_, _) => SafeUiInvoke(OnBackgroundBatchFlushed);
        _monitor.AlertTriggered += (_, args) =>
            SafeUiInvoke(() => ToastNotificationWindow.ShowToast(args, ShowMainWindow));

        Application.Current.SessionEnding += OnSessionEnding;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;

        if (App.WakeEvent != null)
        {
            _wakeRegistration = ThreadPool.RegisterWaitForSingleObject(
                App.WakeEvent,
                (_, _) => SafeUiInvoke(ShowMainWindow),
                null,
                -1,
                false);
        }

        _trayIcon = new Forms.NotifyIcon
        {
            Icon = ThemeHelper.GetTrayIcon(),
            Text = Loc.Get("Loc_AppTitle"),
            Visible = true
        };

        _trayMenu = new Forms.ContextMenuStrip();
        _trayOpenItem = new Forms.ToolStripMenuItem(Loc.Get("Loc_TrayOpen"), null, (_, _) => ShowMainWindow());
        _trayPauseItem = new Forms.ToolStripMenuItem(Loc.Get("Loc_TrayPause"), null, (_, _) => TogglePause());
        _traySeparator = new Forms.ToolStripSeparator();
        _trayExitItem = new Forms.ToolStripMenuItem(Loc.Get("Loc_TrayExit"), null, (_, _) => ExitApp());

        _trayMenu.Items.Add(_trayOpenItem);
        _trayMenu.Items.Add(_trayPauseItem);
        _trayMenu.Items.Add(_traySeparator);
        _trayMenu.Items.Add(_trayExitItem);

        _trayIcon.ContextMenuStrip = _trayMenu;
        _trayIcon.DoubleClick += (_, _) => ShowMainWindow();

        _isInitialized = true;
        ApplyLocalizedHeaders();
        UpdateThemeButtonsHighlight();
        ApplyPeriodPreset();
        _monitor.Start();
        RefreshView();

        if (_settings.Current.StartMinimized || Environment.GetCommandLineArgs().Contains("--minimized"))
        {
            ShowInTaskbar = false;
            WindowState = WindowState.Minimized;
            Hide();
        }
    }

    private void SafeUiInvoke(Action action)
    {
        if (_isExiting || _isDisposed || Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished)
            return;

        try { Dispatcher.Invoke(action); }
        catch (TaskCanceledException) { }
        catch (OperationCanceledException) { }
    }

    private void ApplyLocalizedHeaders()
    {
        SummaryGrid.Columns[0].Header = Loc.Get("Loc_ColProgram");
        SummaryGrid.Columns[1].Header = Loc.Get("Loc_ColSource");
        SummaryGrid.Columns[2].Header = Loc.Get("Loc_ColProtocols");
        SummaryGrid.Columns[3].Header = Loc.Get("Loc_ColDownloaded");
        SummaryGrid.Columns[4].Header = Loc.Get("Loc_ColWritten");
        SummaryGrid.Columns[5].Header = Loc.Get("Loc_ColEvents");
        SummaryGrid.Columns[6].Header = Loc.Get("Loc_ColLastSeen");
        SummaryGrid.Columns[7].Header = Loc.Get("Loc_ColDomains");

        EventsGrid.Columns[0].Header = Loc.Get("Loc_ColDateTime");
        EventsGrid.Columns[1].Header = Loc.Get("Loc_ColProgram");
        EventsGrid.Columns[2].Header = Loc.Get("Loc_ColSource");
        EventsGrid.Columns[3].Header = Loc.Get("Loc_ColProtocols");
        EventsGrid.Columns[4].Header = Loc.Get("Loc_ColDownloaded");
        EventsGrid.Columns[5].Header = Loc.Get("Loc_ColWritten");
        EventsGrid.Columns[6].Header = Loc.Get("Loc_ColDomains");
        EventsGrid.Columns[7].Header = Loc.Get("Loc_ColFiles");

        DetailHostsGrid.Columns[0].Header = Loc.Get("Loc_ColHost");
        DetailHostsGrid.Columns[1].Header = Loc.Get("Loc_ColProtocol");
        DetailHostsGrid.Columns[2].Header = Loc.Get("Loc_ColDownloaded");

        _trayOpenItem.Text = Loc.Get("Loc_TrayOpen");
        _trayPauseItem.Text = _monitor.IsPaused ? Loc.Get("Loc_TrayResume") : Loc.Get("Loc_TrayPause");
        _trayExitItem.Text = Loc.Get("Loc_TrayExit");
        PauseButton.Content = _monitor.IsPaused ? Loc.Get("Loc_TrayResume") : Loc.Get("Loc_TrayPause");
    }

    private void OnBackgroundBatchFlushed()
    {
        if (!IsVisible || WindowState == WindowState.Minimized || AutoRefreshCheck.IsChecked != true)
            UpdateStatusBarAndTrayOnly();
        else
            RefreshView();
    }

    private void UpdateStatusBarAndTrayOnly()
    {
        var (dbCount, todayBytes, dbSize) = _db.GetStats();
        var stateLabel = _monitor.IsPaused ? Loc.Get("Loc_StatePaused") : Loc.Get("Loc_StateFrozen");
        var themeLabel = ThemeHelper.IsFluentActive ? Loc.Get("Loc_ThemeFluent") : Loc.Get("Loc_ThemeClassic");
        StatusBarText.Text = Loc.Format("Loc_StatusFormat",
            stateLabel, themeLabel, _feeds.LoadedDomainsCount + _feeds.LoadedIpsCount,
            ByteFormatter.Format(todayBytes), dbCount, ByteFormatter.Format(dbSize));

        _trayIcon.Text = _monitor.IsPaused
            ? Loc.Get("Loc_TrayTooltipPaused")
            : Loc.Format("Loc_TrayTooltipToday", ByteFormatter.Format(todayBytes));
    }

    private void QuickTheme_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string pref)
        {
            _settings.Current.ThemePreference = pref;
            _settings.Save();
            ThemeHelper.ApplyTheme(pref);
            UpdateThemeButtonsHighlight();
        }
    }

    private void UpdateThemeButtonsHighlight()
    {
        var pref = _settings.Current.ThemePreference;
        var activeBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#0078D4"));
        var normalBrush = TryFindResource("AppTextPrimary") as Brush ?? Brushes.Gray;

        ThemeLightBtn.Foreground = pref == "Light" ? activeBrush : normalBrush;
        ThemeDarkBtn.Foreground = pref == "Dark" ? activeBrush : normalBrush;
        ThemeSystemBtn.Foreground = pref == "System" ? activeBrush : normalBrush;

        ThemeLightBtn.Opacity = pref == "Light" ? 1.0 : 0.55;
        ThemeDarkBtn.Opacity = pref == "Dark" ? 1.0 : 0.55;
        ThemeSystemBtn.Opacity = pref == "System" ? 1.0 : 0.55;
    }

    private void SettingsButton_Click(object sender, RoutedEventArgs e)
    {
        var win = new SettingsWindow(_settings, _db, _feeds) { Owner = this };
        if (win.ShowDialog() == true || win.DatabaseChanged)
        {
            _lastDetailSignature = null;
            ApplyLocalizedHeaders();
            UpdateThemeButtonsHighlight();
            RefreshView();
        }
    }

    private void PeriodCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_isInitialized) return;
        _selectedBucket = null;
        ApplyPeriodPreset();
        RefreshView();
    }

    private void ApplyPeriodPreset()
    {
        var now = DateTime.Now;
        bool isCustom = PeriodCombo.SelectedIndex == 5;

        FromDatePicker.IsEnabled = isCustom;
        ToDatePicker.IsEnabled = isCustom;

        if (!isCustom)
        {
            _isInitialized = false;
            FromDatePicker.SelectedDate = PeriodCombo.SelectedIndex switch
            {
                0 => now.Date,
                1 => now.Date,
                2 => now.AddDays(-1).Date,
                3 => now.AddDays(-7).Date,
                4 => now.AddDays(-30).Date,
                _ => now.Date
            };
            ToDatePicker.SelectedDate = now.Date;
            _isInitialized = true;
        }
    }

    private (DateTime From, DateTime To) GetSelectedRange()
    {
        var now = DateTime.Now;
        return PeriodCombo.SelectedIndex switch
        {
            0 => (now.AddHours(-1), now),
            1 => (now.Date, now.Date.AddDays(1).AddSeconds(-1)),
            2 => (now.AddHours(-24), now),
            3 => (now.Date.AddDays(-6), now.Date.AddDays(1).AddSeconds(-1)),
            4 => (now.Date.AddDays(-29), now.Date.AddDays(1).AddSeconds(-1)),
            _ => (
                (FromDatePicker.SelectedDate ?? now.Date).Date,
                (ToDatePicker.SelectedDate ?? now.Date).Date.AddDays(1).AddSeconds(-1)
            )
        };
    }

    private long GetMinBytesFilter()
    {
        if (MinSizeCombo.SelectedItem is ComboBoxItem item &&
            long.TryParse(item.Tag?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var val))
            return val;
        return 0;
    }

    private static string NormalizeSourceType(string? raw) =>
        raw == "Вручную / Внутр." || string.IsNullOrWhiteSpace(raw) ? "Вручную" : raw;

    private void RefreshView()
    {
        if (!_isInitialized) return;

        var (from, to) = GetSelectedRange();
        if (from > to) (from, to) = (to.Date, from.Date.AddDays(1).AddSeconds(-1));

        var search = SearchBox.Text?.Trim();
        var hideBrowsers = HideBrowsersCheck.IsChecked == true;
        var minBytes = GetMinBytesFilter();
        var sourceFilter = (SourceFilterCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString();

        var allInRange = _db.GetRecords(from, to, search, hideBrowsers, _settings.IsBrowser);

        if (!string.IsNullOrEmpty(sourceFilter))
        {
            allInRange = allInRange
                .Where(r => string.Equals(NormalizeSourceType(r.SourceType), sourceFilter, StringComparison.OrdinalIgnoreCase))
                .ToList();
        }

        var buckets = _db.BuildHistogram(allInRange, from, to);
        if (_selectedBucket != null)
        {
            var match = buckets.FirstOrDefault(b => b.StartLocal == _selectedBucket.StartLocal);
            if (match != null)
            {
                match.IsSelected = true;
                _selectedBucket = match;
            }
            else
            {
                _selectedBucket = null;
            }
        }
        HistogramItems.ItemsSource = buckets;
        ClearBucketButton.Visibility = _selectedBucket != null ? Visibility.Visible : Visibility.Collapsed;

        var filteredRecords = _selectedBucket != null
            ? allInRange.Where(r => r.TimestampLocal >= _selectedBucket.StartLocal && r.TimestampLocal < _selectedBucket.EndLocal).ToList()
            : allInRange;

        var periodTotal = filteredRecords.Sum(r => r.BytesDownloaded);
        HistogramTitleText.Text = _selectedBucket != null
            ? Loc.Format("Loc_HistogramBucket",
                _selectedBucket.StartLocal.ToString("dd.MM HH:mm", CultureInfo.CurrentCulture),
                _selectedBucket.EndLocal.ToString("HH:mm", CultureInfo.CurrentCulture),
                ByteFormatter.Format(periodTotal))
            : Loc.Format("Loc_HistogramAll", ByteFormatter.Format(periodTotal));

        bool isSummary = ModeSummaryRadio.IsChecked == true;
        SummaryGrid.Visibility = isSummary ? Visibility.Visible : Visibility.Collapsed;
        EventsGrid.Visibility = isSummary ? Visibility.Collapsed : Visibility.Visible;

        if (isSummary)
            UpdateSummaryGridPreservingState(filteredRecords, minBytes);
        else
            UpdateEventsGridPreservingState(filteredRecords, minBytes);

        var (dbCount, todayBytes, dbSize) = _db.GetStats();
        var stateLabel = _monitor.IsPaused ? Loc.Get("Loc_StatePaused") : Loc.Get("Loc_StateActive");
        var themeLabel = ThemeHelper.IsFluentActive ? Loc.Get("Loc_ThemeFluent") : Loc.Get("Loc_ThemeClassic");
        StatusBarText.Text = Loc.Format("Loc_StatusFormat",
            stateLabel, themeLabel, _feeds.LoadedDomainsCount + _feeds.LoadedIpsCount,
            ByteFormatter.Format(todayBytes), dbCount, ByteFormatter.Format(dbSize));

        _trayIcon.Text = _monitor.IsPaused
            ? Loc.Get("Loc_TrayTooltipPaused")
            : Loc.Format("Loc_TrayTooltipToday", ByteFormatter.Format(todayBytes));
    }

    private void UpdateSummaryGridPreservingState(List<ActivityRecord> filteredRecords, long minBytes)
    {
        var selectedKey = (SummaryGrid.SelectedItem as ProcessSummaryRow)?.Key;
        var scrollViewer = FindVisualChild<ScrollViewer>(SummaryGrid);
        double? savedOffset = scrollViewer?.VerticalOffset;

        var summaries = _db.BuildSummaries(filteredRecords, minBytes);

        _suppressSelectionUpdate = true;
        SummaryGrid.ItemsSource = summaries;

        ProcessSummaryRow? restored = null;
        if (!string.IsNullOrEmpty(selectedKey))
            restored = summaries.FirstOrDefault(s => s.Key == selectedKey);

        if (restored != null)
            SummaryGrid.SelectedItem = restored;
        else if (summaries.Count > 0 && selectedKey == null)
            SummaryGrid.SelectedIndex = 0;

        _suppressSelectionUpdate = false;
        UpdateDetailsFromSelection(force: false);

        if (savedOffset.HasValue && scrollViewer != null)
        {
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
            {
                scrollViewer.ScrollToVerticalOffset(savedOffset.Value);
            });
        }
    }

    private void UpdateEventsGridPreservingState(List<ActivityRecord> filteredRecords, long minBytes)
    {
        long? selectedId = (EventsGrid.SelectedItem as ActivityRecord)?.Id;
        var scrollViewer = FindVisualChild<ScrollViewer>(EventsGrid);
        double? savedOffset = scrollViewer?.VerticalOffset;

        var events = filteredRecords.Where(r => r.BytesDownloaded >= minBytes).ToList();

        _suppressSelectionUpdate = true;
        EventsGrid.ItemsSource = events;

        ActivityRecord? restored = null;
        if (selectedId.HasValue)
            restored = events.FirstOrDefault(r => r.Id == selectedId.Value);

        if (restored != null)
            EventsGrid.SelectedItem = restored;
        else if (events.Count > 0 && !selectedId.HasValue)
            EventsGrid.SelectedIndex = 0;

        _suppressSelectionUpdate = false;
        UpdateDetailsFromSelection(force: false);

        if (savedOffset.HasValue && scrollViewer != null)
        {
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
            {
                scrollViewer.ScrollToVerticalOffset(savedOffset.Value);
            });
        }
    }

    private static T? FindVisualChild<T>(DependencyObject parent) where T : DependencyObject
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            if (child is T typed) return typed;
            var found = FindVisualChild<T>(child);
            if (found != null) return found;
        }
        return null;
    }

    private void FilterChanged(object sender, RoutedEventArgs e)
    {
        if (!_isInitialized) return;
        _lastDetailSignature = null;
        RefreshView();
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isInitialized) return;
        RefreshView();
    }

    private void HistogramBar_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement fe && fe.DataContext is HistogramBucket bucket)
        {
            _selectedBucket = _selectedBucket?.StartLocal == bucket.StartLocal ? null : bucket;
            RefreshView();
        }
    }

    private void ClearBucketFilter_Click(object sender, RoutedEventArgs e)
    {
        _selectedBucket = null;
        RefreshView();
    }

    private void Grid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelectionUpdate) return;
        UpdateDetailsFromSelection(force: true);
    }

    private void UpdateDetailsFromSelection(bool force)
    {
        if (ModeSummaryRadio.IsChecked == true && SummaryGrid.SelectedItem is ProcessSummaryRow s)
        {
            var sig = $"S|{s.Key}|{s.TotalDownloaded}|{s.TotalWritten}|{Loc.IsRussian}";
            if (!force && sig == _lastDetailSignature) return;
            _lastDetailSignature = sig;
            ShowDetails(s.EndpointStats, s.AttributionDetails, s.ExePath, s.ParentInfo, s.CommandLine, s.WrittenFiles, s.BitsInfo, s.ThreatDetails, s.ProcessUser);
        }
        else if (ModeEventsRadio.IsChecked == true && EventsGrid.SelectedItem is ActivityRecord r)
        {
            var sig = $"E|{r.Id}|{r.BytesDownloaded}|{Loc.IsRussian}";
            if (!force && sig == _lastDetailSignature) return;
            _lastDetailSignature = sig;
            ShowDetails(r.ParsedEndpoints, r.AttributionDetails, r.ExePath, r.ParentInfo, r.CommandLine, r.WrittenFiles, r.BitsInfo, r.ThreatDetails, r.ProcessUser);
        }
        else
        {
            _lastDetailSignature = null;
            ShowDetails(new List<EndpointStat>(), "", "", "", "", "", "", "", "");
        }
    }

    private void ShowDetails(
        List<EndpointStat> hosts,
        string attribution,
        string exePath,
        string parentInfo,
        string cmd,
        string files,
        string bits,
        string threatDetails,
        string processUser)
    {
        var localizedAttr = AttributionFormatter.Localize(attribution);
        var localizedFiles = AttributionFormatter.LocalizeFileUnits(files);

        DetailHostsGrid.ItemsSource = hosts;
        DetailSourceBox.Text = ByteFormatter.ToSingleLine(localizedAttr);
        DetailSourceBox.ToolTip = string.IsNullOrWhiteSpace(localizedAttr) ? null : localizedAttr;
        DetailExeBox.Text = exePath;
        DetailParentBox.Text = parentInfo;
        DetailCmdBox.Text = cmd;
        DetailFilesBox.Text = string.IsNullOrWhiteSpace(localizedFiles) ? Loc.Get("Loc_NoFiles") : localizedFiles;

        UpdateDynamicContextBox(bits, threatDetails, localizedAttr, exePath, localizedFiles, processUser);

        _currentTargets = SourceControlWindow.ParseTargets(attribution);
        UpdateSourceActionUI();
    }

    private void UpdateDynamicContextBox(
        string bits,
        string threatDetails,
        string localizedAttribution,
        string exePath,
        string files,
        string processUser)
    {
        var sb = new StringBuilder();
        string? cachedHash = TryGetCachedSha256(exePath, out bool needAsyncHash);

        if (!string.IsNullOrWhiteSpace(bits))
        {
            DetailContextTitle.Text = Loc.Get("Loc_DetailBitsTitle");
            if (!string.IsNullOrWhiteSpace(processUser))
                sb.AppendLine(CultureInfo.CurrentCulture, $"{(Loc.IsRussian ? "Запущен от:" : "Run as:")} {processUser}");
            sb.AppendLine(bits.Trim());

            if (!string.IsNullOrWhiteSpace(threatDetails))
            {
                sb.AppendLine();
                sb.AppendLine(Loc.IsRussian ? "[Срабатывания баз адресов]" : "[Flagged addresses]");
                sb.AppendLine(threatDetails.Trim());
            }

            DetailBitsBox.Text = sb.ToString().TrimEnd();
            return;
        }

        if (!string.IsNullOrWhiteSpace(threatDetails))
        {
            DetailContextTitle.Text = Loc.IsRussian
                ? "Срабатывания баз адресов и детали:"
                : "Flagged Addresses & Details:";
            sb.AppendLine(threatDetails.Trim());
            sb.AppendLine();
        }
        else
        {
            DetailContextTitle.Text = Loc.IsRussian
                ? "Подробности источника и файла:"
                : "Process & Trigger Details:";
        }

        if (!string.IsNullOrWhiteSpace(processUser))
            sb.AppendLine(Loc.IsRussian ? $"Запущен от: {processUser}" : $"Run as:     {processUser}");

        if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
        {
            try
            {
                var ver = FileVersionInfo.GetVersionInfo(exePath);
                var fi = new FileInfo(exePath);
                var desc = ver.FileDescription?.Trim();
                var prodVer = ver.ProductVersion?.Trim();

                if (!string.IsNullOrWhiteSpace(desc) || !string.IsNullOrWhiteSpace(prodVer))
                {
                    var label = Loc.IsRussian ? "Описание:  " : "File info:  ";
                    sb.AppendLine($"{label}{desc} {(string.IsNullOrWhiteSpace(prodVer) ? "" : $"(v{prodVer})")}".TrimEnd());
                }

                sb.AppendLine(Loc.IsRussian
                    ? string.Create(CultureInfo.CurrentCulture, $"Файл:       {ByteFormatter.Format(fi.Length)} | Изменён: {fi.LastWriteTime:dd.MM.yyyy HH:mm}")
                    : string.Create(CultureInfo.CurrentCulture, $"Binary:     {ByteFormatter.Format(fi.Length)} | Modified: {fi.LastWriteTime:dd.MM.yyyy HH:mm}"));

                if (!string.IsNullOrEmpty(cachedHash))
                    sb.AppendLine(CultureInfo.InvariantCulture, $"SHA-256:    {cachedHash}");
                else if (needAsyncHash)
                {
                    sb.AppendLine(Loc.IsRussian ? "SHA-256:    (вычисляется...)" : "SHA-256:    (computing...)");
                    _ = ComputeAndRefreshSha256Async(exePath, bits, threatDetails, localizedAttribution, files, processUser);
                }
            }
            catch { }
        }

        if (!string.IsNullOrWhiteSpace(localizedAttribution))
        {
            if (sb.Length > 0) sb.AppendLine();
            sb.AppendLine(localizedAttribution.Trim());
        }

        var folderSummary = SummarizeFolders(files);
        if (!string.IsNullOrWhiteSpace(folderSummary))
        {
            if (sb.Length > 0) sb.AppendLine();
            sb.AppendLine(Loc.IsRussian ? "Основные папки записи:" : "Top output folders:");
            sb.AppendLine(folderSummary);
        }

        DetailBitsBox.Text = sb.Length > 0 ? sb.ToString().TrimEnd() : "—";
    }

    private string? TryGetCachedSha256(string exePath, out bool fileExists)
    {
        fileExists = false;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return null;

        fileExists = true;
        try
        {
            var ticks = File.GetLastWriteTimeUtc(exePath).Ticks;
            var key = $"{exePath}|{ticks}";
            lock (_sha256Cache)
            {
                return _sha256Cache.TryGetValue(key, out var hash) ? hash : null;
            }
        }
        catch
        {
            return null;
        }
    }

    private async Task ComputeAndRefreshSha256Async(
        string exePath,
        string bits,
        string threatDetails,
        string localizedAttribution,
        string files,
        string processUser)
    {
        var hash = await Task.Run(() => ComputeSha256(exePath));
        if (string.IsNullOrEmpty(hash)) return;

        SafeUiInvoke(() =>
        {
            if (DetailExeBox.Text.Equals(exePath, StringComparison.OrdinalIgnoreCase))
                UpdateDynamicContextBox(bits, threatDetails, localizedAttribution, exePath, files, processUser);
        });
    }

    private string? ComputeSha256(string exePath)
    {
        try
        {
            if (!File.Exists(exePath)) return null;
            var ticks = File.GetLastWriteTimeUtc(exePath).Ticks;
            var key = $"{exePath}|{ticks}";

            lock (_sha256Cache)
            {
                if (_sha256Cache.TryGetValue(key, out var existing))
                    return existing;
            }

            using var fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hashBytes = SHA256.HashData(fs);
            var hash = Convert.ToHexStringLower(hashBytes);

            lock (_sha256Cache)
            {
                if (_sha256Cache.Count > 500) _sha256Cache.Clear();
                _sha256Cache[key] = hash;
            }
            return hash;
        }
        catch
        {
            return null;
        }
    }

    private static string SummarizeFolders(string files)
    {
        if (string.IsNullOrWhiteSpace(files)) return "";

        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in files.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith('(')) continue;

            int sizeIdx = line.LastIndexOf(" (", StringComparison.Ordinal);
            var filePath = sizeIdx > 0 ? line[..sizeIdx] : line;
            var dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrWhiteSpace(dir))
                counts[dir] = counts.TryGetValue(dir, out var c) ? c + 1 : 1;
        }

        if (counts.Count == 0) return "";

        var unit = Loc.IsRussian ? "файл." : "files";
        return string.Join("\n", counts
            .OrderByDescending(kv => kv.Value)
            .Take(4)
            .Select(kv => string.Create(CultureInfo.CurrentCulture, $"• {kv.Key} ({kv.Value} {unit})")));
    }

    private void UpdateSourceActionUI()
    {
        var taskTarget = _currentTargets.FirstOrDefault(t => t.Kind == SourceTargetKind.Task);
        var svcTarget = _currentTargets.FirstOrDefault(t => t.Kind == SourceTargetKind.Service);
        var primary = taskTarget ?? svcTarget ?? _currentTargets.FirstOrDefault();

        var ctx = SummaryGrid.ContextMenu;
        var manageItem = ctx?.Items.OfType<MenuItem>().FirstOrDefault(m => Equals(m.Tag, "ManageSource"));
        var manageSep = ctx?.Items.OfType<Separator>().FirstOrDefault(s => Equals(s.Tag, "ManageSep"));

        if (primary != null)
        {
            if (manageItem != null)
            {
                manageItem.Visibility = Visibility.Visible;
                manageItem.Header = primary.Kind switch
                {
                    SourceTargetKind.Task => $"{(Loc.IsRussian ? "Управление задачей" : "Manage task")}: {primary.Id}",
                    SourceTargetKind.Service => $"{(Loc.IsRussian ? "Управление службой" : "Manage service")}: {primary.Id}",
                    SourceTargetKind.Autorun => $"{(Loc.IsRussian ? "Открыть автозагрузку" : "Open autorun")}: {primary.Extra}",
                    _ => primary.DisplayTitle
                };
            }
            if (manageSep != null)
                manageSep.Visibility = Visibility.Visible;
        }
        else
        {
            if (manageItem != null) manageItem.Visibility = Visibility.Collapsed;
            if (manageSep != null) manageSep.Visibility = Visibility.Collapsed;
        }

        BtnTasks.FontWeight = taskTarget != null ? FontWeights.SemiBold : FontWeights.Normal;
        BtnTasks.ToolTip = taskTarget != null
            ? (Loc.IsRussian ? $"Открыть управление задачей: {taskTarget.Id}" : $"Manage task: {taskTarget.Id}")
            : null;

        BtnServices.FontWeight = svcTarget != null ? FontWeights.SemiBold : FontWeights.Normal;
        BtnServices.ToolTip = svcTarget != null
            ? (Loc.IsRussian ? $"Открыть управление службой: {svcTarget.Id}" : $"Manage service: {svcTarget.Id}")
            : null;
    }

    private void ManageSource_Click(object sender, RoutedEventArgs e)
    {
        if (_currentTargets.Count == 0) return;
        var preferred = _currentTargets.Any(t => t.Kind == SourceTargetKind.Task)
            ? SourceTargetKind.Task
            : _currentTargets[0].Kind;
        new SourceControlWindow(_currentTargets, preferred) { Owner = this }.ShowDialog();
    }

    private async Task<string?> EnsureSelectedExeHashAsync()
    {
        var exe = DetailExeBox.Text?.Trim();
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
        {
            MessageBox.Show(
                Loc.IsRussian ? "Исполняемый файл не найден на диске." : "Executable file not found on disk.",
                "SHA-256", MessageBoxButton.OK, MessageBoxImage.Information);
            return null;
        }

        var hash = await Task.Run(() => ComputeSha256(exe));
        if (string.IsNullOrEmpty(hash))
        {
            MessageBox.Show(
                Loc.IsRussian ? "Не удалось вычислить SHA-256 файла." : "Failed to compute SHA-256.",
                "SHA-256", MessageBoxButton.OK, MessageBoxImage.Warning);
            return null;
        }
        return hash;
    }

    private async void CheckHashProvider_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not MenuItem item || item.Tag is not string provider) return;
        var hash = await EnsureSelectedExeHashAsync();
        if (string.IsNullOrEmpty(hash)) return;

        if (provider == "Kaspersky")
        {
            Clipboard.SetText(hash);
            Process.Start(new ProcessStartInfo("https://opentip.kaspersky.com/") { UseShellExecute = true });
            ToastNotificationWindow.ShowToast(new ToastAlertEventArgs
            {
                Title = "Kaspersky OpenTIP",
                Message = Loc.IsRussian
                    ? "SHA-256 скопирован в буфер — вставьте его (Ctrl+V) в поиск на открывшемся сайте."
                    : "SHA-256 copied to clipboard — paste it (Ctrl+V) into the search box.",
                ColorType = "Info"
            }, ShowMainWindow);
            return;
        }

        var url = provider switch
        {
            "MetaDefender" => $"https://metadefender.opswat.com/results/file/{hash}/hash/overview",
            "HybridAnalysis" => $"https://www.hybrid-analysis.com/search?query={hash}",
            "MalwareBazaar" => $"https://bazaar.abuse.ch/sample/{hash}/",
            _ => $"https://www.virustotal.com/gui/file/{hash}"
        };

        Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    }

    private async void CopySha256_Click(object sender, RoutedEventArgs e)
    {
        var hash = await EnsureSelectedExeHashAsync();
        if (string.IsNullOrEmpty(hash)) return;

        Clipboard.SetText(hash);
        ToastNotificationWindow.ShowToast(new ToastAlertEventArgs
        {
            Title = "SHA-256",
            Message = Loc.IsRussian ? $"Хэш скопирован:\n{hash}" : $"Hash copied:\n{hash}",
            ColorType = "Info"
        }, ShowMainWindow);
    }

    private void SearchOnline_Click(object sender, RoutedEventArgs e)
    {
        var selected = GetSelectedProcessInfo();
        if (selected == null) return;

        string query;
        var task = _currentTargets.FirstOrDefault(t => t.Kind == SourceTargetKind.Task);
        var svc = _currentTargets.FirstOrDefault(t => t.Kind == SourceTargetKind.Service);

        if (task != null)
            query = $"{Path.GetFileName(task.Id)} windows scheduled task";
        else if (svc != null)
            query = $"{svc.Id} windows service";
        else
            query = $"{selected.Value.ProcessName} {selected.Value.Publisher}".Trim();

        Process.Start(new ProcessStartInfo($"https://www.google.com/search?q={Uri.EscapeDataString(query)}") { UseShellExecute = true });
    }

    private (string ProcessName, string ExePath, string Publisher)? GetSelectedProcessInfo()
    {
        if (ModeSummaryRadio.IsChecked == true && SummaryGrid.SelectedItem is ProcessSummaryRow s)
            return (s.ProcessName, s.ExePath, s.Publisher);
        if (ModeEventsRadio.IsChecked == true && EventsGrid.SelectedItem is ActivityRecord r)
            return (r.ProcessName, r.ExePath, r.Publisher);
        return null;
    }

    private void ExcludeSelected_Click(object sender, RoutedEventArgs e)
    {
        var selected = GetSelectedProcessInfo();
        if (selected == null || string.IsNullOrWhiteSpace(selected.Value.ProcessName))
        {
            MessageBox.Show(Loc.IsRussian ? "Сначала выберите программу в таблице." : "Select a program in the table first.");
            return;
        }

        var name = selected.Value.ProcessName;
        var text = Loc.IsRussian
            ? $"Добавить «{name}» в список исключений?\nЭта программа больше не будет отслеживаться и записываться в БД."
            : $"Add «{name}» to exclusions?\nThis program will no longer be tracked or saved to the DB.";

        if (MessageBox.Show(text, Loc.Get("Loc_BtnExclude"), MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
        {
            _settings.AddExclusion(name);
        }
    }

    private void PauseButton_Click(object sender, RoutedEventArgs e) => TogglePause();

    private void TogglePause()
    {
        _monitor.IsPaused = !_monitor.IsPaused;
        PauseButton.Content = _monitor.IsPaused ? Loc.Get("Loc_TrayResume") : Loc.Get("Loc_TrayPause");
        _trayPauseItem.Text = _monitor.IsPaused ? Loc.Get("Loc_TrayResume") : Loc.Get("Loc_TrayPause");
        RefreshView();
    }

    private void RefreshButton_Click(object sender, RoutedEventArgs e) => RefreshView();

    private void OpenExeFolder_Click(object sender, RoutedEventArgs e)
    {
        var exe = DetailExeBox.Text?.Trim();
        if (string.IsNullOrWhiteSpace(exe)) return;

        if (File.Exists(exe))
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{exe}\"") { UseShellExecute = true });
        else
        {
            var dir = Path.GetDirectoryName(exe);
            if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
            else
                MessageBox.Show(exe, "Not found");
        }
    }

    private void OpenWrittenFolder_Click(object sender, RoutedEventArgs e)
    {
        var firstLine = DetailFilesBox.Text?
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault()?.Trim();

        if (string.IsNullOrWhiteSpace(firstLine) || firstLine.StartsWith('(')) return;

        var sizeIdx = firstLine.LastIndexOf(" (", StringComparison.Ordinal);
        var filePath = sizeIdx > 0 ? firstLine[..sizeIdx] : firstLine;
        var dir = Path.GetDirectoryName(filePath);

        if (File.Exists(filePath))
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{filePath}\"") { UseShellExecute = true });
        else if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
        else
            MessageBox.Show(
                (Loc.IsRussian
                    ? "Файл и его папка уже удалены с диска:\n"
                    : "The file and folder have already been deleted:\n") + filePath);
    }

    private void OpenTaskScheduler_Click(object sender, RoutedEventArgs e)
    {
        if (_currentTargets.Any(t => t.Kind == SourceTargetKind.Task))
            new SourceControlWindow(_currentTargets, SourceTargetKind.Task) { Owner = this }.ShowDialog();
        else
            Process.Start(new ProcessStartInfo("taskschd.msc") { UseShellExecute = true });
    }

    private void OpenServices_Click(object sender, RoutedEventArgs e)
    {
        if (_currentTargets.Any(t => t.Kind == SourceTargetKind.Service))
            new SourceControlWindow(_currentTargets, SourceTargetKind.Service) { Owner = this }.ShowDialog();
        else
            Process.Start(new ProcessStartInfo("services.msc") { UseShellExecute = true });
    }

    private void CopyReport_Click(object sender, RoutedEventArgs e)
    {
        var hosts = DetailHostsGrid.ItemsSource is IEnumerable<EndpointStat> list
            ? string.Join("\n", list.Select(h => $"  {h.DisplayHost} | {h.Protocol} | {h.BytesFormatted}" + (string.IsNullOrEmpty(h.ThreatFeed) ? "" : $" | [! {h.ThreatFeed}]")))
            : "";

        var report = $"""
            Exe: {DetailExeBox.Text}
            Parent: {DetailParentBox.Text}
            Cmd: {DetailCmdBox.Text}

            Trigger:
            {DetailSourceBox.ToolTip ?? DetailSourceBox.Text}

            Traffic:
            {hosts}

            Details / Context:
            {DetailBitsBox.Text}

            Files:
            {DetailFilesBox.Text}
            """;

        Clipboard.SetText(report);
        MessageBox.Show(Loc.IsRussian ? "Отчёт скопирован в буфер обмена." : "Report copied to clipboard.", "OK", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void ShowMainWindow()
    {
        ShowInTaskbar = true;
        Show();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        Activate();
        RefreshView();
    }

    private void OnSessionEnding(object sender, SessionEndingCancelEventArgs e) => ExitApp();

    private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Resume)
            _monitor.RefreshDnsCache();
    }

    private void ExitApp()
    {
        _isExiting = true;
        Dispose();
        Application.Current.Shutdown();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        ArgumentNullException.ThrowIfNull(e);

        if (!_isExiting)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        Dispose();
        base.OnClosing(e);
    }

    public void Dispose()
    {
        if (_isDisposed) return;
        _isDisposed = true;

        if (Application.Current != null)
            Application.Current.SessionEnding -= OnSessionEnding;
        SystemEvents.PowerModeChanged -= OnPowerModeChanged;

        _wakeRegistration?.Unregister(null);
        _wakeRegistration = null;

        _monitor.Dispose();
        _trayIcon.Visible = false;
        _trayIcon.Dispose();
        _trayOpenItem.Dispose();
        _trayPauseItem.Dispose();
        _traySeparator.Dispose();
        _trayExitItem.Dispose();
        _trayMenu.Dispose();
    }
}