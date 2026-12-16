using System;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;

namespace NetDiskWatch;

public sealed partial class SettingsWindow : Window
{
    private readonly SettingsService _settings;
    private readonly DatabaseService _db;
    private readonly ThreatFeedService _feeds;
    private ObservableCollection<ThreatFeedConfig> _editableFeeds = new();

    public bool DatabaseChanged { get; private set; }

    public SettingsWindow(SettingsService settings, DatabaseService db, ThreatFeedService feeds)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(feeds);

        InitializeComponent();
        ThemeHelper.ApplyWindowIcon(this);

        _settings = settings;
        _db = db;
        _feeds = feeds;

        ApplyLocalizedHeaders();
        LoadValues();
        RefreshDbInfo();
        RefreshFeedsInfo();
    }

    private void ApplyLocalizedHeaders()
    {
        FeedsGrid.Columns[0].Header = Loc.Get("Loc_FeedColEn");
        FeedsGrid.Columns[1].Header = Loc.Get("Loc_FeedColName");
        FeedsGrid.Columns[2].Header = Loc.Get("Loc_FeedColColor");
        FeedsGrid.Columns[3].Header = Loc.Get("Loc_FeedColStatus");
        FeedsGrid.Columns[4].Header = Loc.Get("Loc_FeedColUrl");
    }

    private void LoadValues()
    {
        var s = _settings.Current;

        SelectByTag(LanguageCombo, s.LanguagePreference, 0);
        SelectByTag(ThemeCombo, s.ThemePreference, 0);
        AutostartCheck.IsChecked = AttributionInspector.IsOwnAutostartEnabled();
        StartMinimizedCheck.IsChecked = s.StartMinimized;

        ThreatAlertsCheck.IsChecked = s.ThreatAlertsEnabled;
        LargeAlertCheck.IsChecked = s.LargeDownloadAlertEnabled;
        LargeAlertMbBox.Text = s.LargeDownloadAlertMb.ToString(CultureInfo.InvariantCulture);

        _editableFeeds = new ObservableCollection<ThreatFeedConfig>(
            s.ThreatFeeds.Select(f => new ThreatFeedConfig
            {
                Name = f.Name,
                Url = f.Url,
                Enabled = f.Enabled,
                Color = f.Color,
                LastStatus = f.LastStatus
            }));
        FeedsGrid.ItemsSource = _editableFeeds;

        SelectByTag(MinRecordCombo, s.MinRecordBytes.ToString(CultureInfo.InvariantCulture), 0);

        ExclusionsListBox.Items.Clear();
        foreach (var item in s.ExcludedProcesses.OrderBy(x => x))
            ExclusionsListBox.Items.Add(item);

        AutoCompressCheck.IsChecked = s.AutoCompressEnabled;
        CompressDaysBox.Text = s.CompressOlderThanDays.ToString(CultureInfo.InvariantCulture);
        AutoDeleteCheck.IsChecked = s.AutoDeleteEnabled;
        DeleteDaysBox.Text = s.DeleteOlderThanDays.ToString(CultureInfo.InvariantCulture);
    }

    private void RefreshDbInfo()
    {
        var (count, _, size) = _db.GetStats();
        DbInfoText.Text = Loc.IsRussian
            ? string.Create(CultureInfo.CurrentCulture, $"Файл: {_db.DbPath}\nРазмер: {ByteFormatter.Format(size)} | Всего записей: {count}")
            : string.Create(CultureInfo.CurrentCulture, $"File: {_db.DbPath}\nSize: {ByteFormatter.Format(size)} | Total records: {count}");
    }

    private void RefreshFeedsInfo()
    {
        var updated = _settings.Current.LastFeedsUpdateUtc.HasValue
            ? _settings.Current.LastFeedsUpdateUtc.Value.ToLocalTime().ToString("dd.MM HH:mm", CultureInfo.CurrentCulture)
            : (Loc.IsRussian ? "ещё не обновлялись" : "never");

        FeedsStatusText.Text = Loc.IsRussian
            ? string.Create(CultureInfo.CurrentCulture, $"В памяти: {_feeds.LoadedDomainsCount:N0} доменов, {_feeds.LoadedIpsCount:N0} IP/подсетей | Обновлено: {updated}")
            : string.Create(CultureInfo.CurrentCulture, $"Loaded: {_feeds.LoadedDomainsCount:N0} domains, {_feeds.LoadedIpsCount:N0} IPs/CIDRs | Updated: {updated}");
    }

    private static void SelectByTag(ComboBox combo, string tag, int fallbackIndex)
    {
        for (int i = 0; i < combo.Items.Count; i++)
        {
            if (combo.Items[i] is ComboBoxItem item &&
                string.Equals(item.Tag?.ToString(), tag, StringComparison.OrdinalIgnoreCase))
            {
                combo.SelectedIndex = i;
                return;
            }
        }
        combo.SelectedIndex = fallbackIndex;
    }

    private void BrowseFeedFile_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Filter = "Text lists (*.txt;*.hosts;*.*)|*.txt;*.hosts;*.*"
        };
        if (dlg.ShowDialog() == true)
            NewFeedUrlBox.Text = dlg.FileName;
    }

    private void AddFeed_Click(object sender, RoutedEventArgs e)
    {
        var name = NewFeedNameBox.Text?.Trim();
        var url = NewFeedUrlBox.Text?.Trim();
        if (string.IsNullOrWhiteSpace(url))
        {
            MessageBox.Show(Loc.IsRussian ? "Укажите URL или путь к файлу." : "Specify a URL or local file path.");
            return;
        }
        if (string.IsNullOrWhiteSpace(name))
            name = Loc.IsRussian ? "Пользовательский список" : "Custom list";

        var color = (NewFeedColorCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Yellow";
        _editableFeeds.Add(new ThreatFeedConfig
        {
            Name = name,
            Url = url,
            Enabled = true,
            Color = color
        });

        NewFeedNameBox.Clear();
        NewFeedUrlBox.Clear();
    }

    private void RemoveFeed_Click(object sender, RoutedEventArgs e)
    {
        if (FeedsGrid.SelectedItem is ThreatFeedConfig feed)
            _editableFeeds.Remove(feed);
    }

    private async void UpdateFeeds_Click(object sender, RoutedEventArgs e)
    {
        UpdateFeedsBtn.IsEnabled = false;
        UpdateFeedsBtn.Content = Loc.Get("Loc_Updating");
        try
        {
            _settings.Current.ThreatFeeds = _editableFeeds.ToList();
            _settings.Save();

            var (ok, fail) = await _feeds.UpdateAllFeedsAsync();
            FeedsGrid.Items.Refresh();
            RefreshFeedsInfo();

            var msg = Loc.IsRussian
                ? string.Create(CultureInfo.CurrentCulture, $"Обновление завершено.\nУспешно: {ok}, ошибок: {fail}\n\nДоменов: {_feeds.LoadedDomainsCount:N0}\nIP/подсетей: {_feeds.LoadedIpsCount:N0}")
                : string.Create(CultureInfo.CurrentCulture, $"Update finished.\nSucceeded: {ok}, failed: {fail}\n\nDomains: {_feeds.LoadedDomainsCount:N0}\nIPs/CIDRs: {_feeds.LoadedIpsCount:N0}");

            MessageBox.Show(msg, Loc.Get("Loc_SetFeedsTitle"), MessageBoxButton.OK,
                fail > 0 && ok == 0 ? MessageBoxImage.Warning : MessageBoxImage.Information);
        }
        finally
        {
            UpdateFeedsBtn.IsEnabled = true;
            UpdateFeedsBtn.Content = Loc.Get("Loc_BtnUpdateFeeds");
        }
    }

    private void AddExclusion_Click(object sender, RoutedEventArgs e)
    {
        var val = NewExclusionBox.Text?.Trim();
        if (string.IsNullOrWhiteSpace(val)) return;

        bool exists = ExclusionsListBox.Items.Cast<string>()
            .Any(x => x.Equals(val, StringComparison.OrdinalIgnoreCase));

        if (!exists)
            ExclusionsListBox.Items.Add(val);

        NewExclusionBox.Clear();
    }

    private void RemoveExclusion_Click(object sender, RoutedEventArgs e)
    {
        if (ExclusionsListBox.SelectedItem != null)
            ExclusionsListBox.Items.Remove(ExclusionsListBox.SelectedItem);
    }

    private void RunMaintenanceNow_Click(object sender, RoutedEventArgs e)
    {
        bool doCompress = AutoCompressCheck.IsChecked == true;
        bool doDelete = AutoDeleteCheck.IsChecked == true;
        int compDays = int.TryParse(CompressDaysBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var cd) && cd > 0 ? cd : 7;
        int delDays = int.TryParse(DeleteDaysBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var dd) && dd > 0 ? dd : 90;

        var (_, _, sizeBefore) = _db.GetStats();
        var (deleted, compFrom, compTo) = _db.RunMaintenance(doCompress, compDays, doDelete, delDays);
        var (_, _, sizeAfter) = _db.GetStats();

        DatabaseChanged = true;
        RefreshDbInfo();

        var msg = Loc.IsRussian
            ? string.Create(CultureInfo.CurrentCulture, $"Обслуживание завершено!\n\nУдалено записей: {deleted}\nСжато записей: {compFrom} → {compTo}\nРазмер БД: {ByteFormatter.Format(sizeBefore)} → {ByteFormatter.Format(sizeAfter)}")
            : string.Create(CultureInfo.CurrentCulture, $"Maintenance completed!\n\nDeleted rows: {deleted}\nCompressed rows: {compFrom} → {compTo}\nDB size: {ByteFormatter.Format(sizeBefore)} → {ByteFormatter.Format(sizeAfter)}");

        MessageBox.Show(msg, Loc.Get("Loc_SetDbTitle"), MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void ClearAllDb_Click(object sender, RoutedEventArgs e)
    {
        var ans = MessageBox.Show(
            Loc.IsRussian ? "Удалить всю историю скачиваний из базы данных?" : "Delete all download history from the database?",
            Loc.Get("Loc_BtnClearDb"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (ans == MessageBoxResult.Yes)
        {
            _db.ClearAll();
            DatabaseChanged = true;
            RefreshDbInfo();
        }
    }

    private void SupportAuthor_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(App.SupportUrl) { UseShellExecute = true });
        }
        catch { }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        var s = _settings.Current;

        if (LanguageCombo.SelectedItem is ComboBoxItem langItem)
            s.LanguagePreference = langItem.Tag?.ToString() ?? "Auto";

        if (ThemeCombo.SelectedItem is ComboBoxItem themeItem)
            s.ThemePreference = themeItem.Tag?.ToString() ?? "System";

        if (MinRecordCombo.SelectedItem is ComboBoxItem minItem &&
            long.TryParse(minItem.Tag?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var minBytes))
            s.MinRecordBytes = minBytes;

        s.StartMinimized = StartMinimizedCheck.IsChecked == true;
        s.ThreatAlertsEnabled = ThreatAlertsCheck.IsChecked == true;
        s.LargeDownloadAlertEnabled = LargeAlertCheck.IsChecked == true;
        s.LargeDownloadAlertMb = int.TryParse(LargeAlertMbBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var mb) && mb > 0 ? mb : 100;
        s.ThreatFeeds = _editableFeeds.ToList();

        s.ExcludedProcesses = ExclusionsListBox.Items.Cast<string>().ToList();
        s.AutoCompressEnabled = AutoCompressCheck.IsChecked == true;
        s.CompressOlderThanDays = int.TryParse(CompressDaysBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var cd) && cd > 0 ? cd : 7;
        s.AutoDeleteEnabled = AutoDeleteCheck.IsChecked == true;
        s.DeleteOlderThanDays = int.TryParse(DeleteDaysBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var dd) && dd > 0 ? dd : 90;

        try
        {
            AttributionInspector.SetOwnAutostart(AutostartCheck.IsChecked == true);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Autostart", MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        _settings.Save();
        _feeds.ReloadFromCache();
        Loc.ApplyLanguage(s.LanguagePreference);
        ThemeHelper.ApplyTheme(s.ThemePreference);
        DialogResult = true;
        Close();
    }
}