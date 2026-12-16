using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using Microsoft.Win32.TaskScheduler;

namespace NetDiskWatch;

public enum SourceTargetKind
{
    Task,
    Service,
    Autorun
}

public sealed class SourceTarget
{
    public SourceTargetKind Kind { get; init; }
    public string Id { get; init; } = "";
    public string Extra { get; init; } = "";

    public string DisplayTitle => Kind switch
    {
        SourceTargetKind.Task => $"{(Loc.IsRussian ? "Задача" : "Task")}: {Id}",
        SourceTargetKind.Service => $"{(Loc.IsRussian ? "Служба" : "Service")}: {Id}",
        SourceTargetKind.Autorun => $"{(Loc.IsRussian ? "Автозагрузка" : "Autorun")}: {Id}",
        _ => Id
    };
}

public sealed partial class SourceControlWindow : Window
{
    private static readonly HashSet<string> CoreWindowsServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "BITS", "wuauserv", "DoSvc", "UsoSvc", "Dnscache", "Schedule", "CryptSvc", "TrustedInstaller"
    };

    private readonly List<SourceTarget> _targets;

    public SourceControlWindow(List<SourceTarget> targets, SourceTargetKind? preferredKind = null)
    {
        ArgumentNullException.ThrowIfNull(targets);

        InitializeComponent();
        ThemeHelper.ApplyWindowIcon(this);

        _targets = targets;
        ApplyTexts();

        TargetsCombo.ItemsSource = _targets;
        var initial = preferredKind.HasValue
            ? _targets.FirstOrDefault(t => t.Kind == preferredKind.Value) ?? _targets[0]
            : _targets[0];
        TargetsCombo.SelectedItem = initial;
    }

    private void ApplyTexts()
    {
        Title = Loc.IsRussian ? "Управление источником запуска" : "Manage Trigger Source";
        TargetLabelText.Text = Loc.IsRussian ? "Найденный объект:" : "Detected target:";
        StartModeLabel.Text = Loc.IsRussian ? "Тип запуска:" : "Startup type:";
        ApplyStartModeBtn.Content = Loc.IsRussian ? "Применить" : "Apply";
        OpenNativeTaskBtn.Content = Loc.IsRussian ? "Открыть taskschd.msc (путь в буфер)" : "Open taskschd.msc (copy path)";
        OpenNativeServiceBtn.Content = Loc.IsRussian ? "Открыть services.msc (имя в буфер)" : "Open services.msc (copy name)";
        CloseBtn.Content = Loc.IsRussian ? "Закрыть" : "Close";

        if (ServiceStartModeCombo.Items[0] is ComboBoxItem c0) c0.Content = Loc.IsRussian ? "Авто" : "Automatic";
        if (ServiceStartModeCombo.Items[1] is ComboBoxItem c1) c1.Content = Loc.IsRussian ? "Вручную" : "Manual";
        if (ServiceStartModeCombo.Items[2] is ComboBoxItem c2) c2.Content = Loc.IsRussian ? "Отключена" : "Disabled";
    }

    public static List<SourceTarget> ParseTargets(string? attributionDetails)
    {
        var list = new List<SourceTarget>();
        if (string.IsNullOrWhiteSpace(attributionDetails))
            return list;

        foreach (var rawLine in attributionDetails.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("[BITS-Заказчик] ", StringComparison.Ordinal))
                line = line["[BITS-Заказчик] ".Length..].Trim();

            if (line.StartsWith("[ПЛАНИРОВЩИК] ", StringComparison.Ordinal))
            {
                var rest = line["[ПЛАНИРОВЩИК] ".Length..];
                int idx = rest.IndexOf(" (", StringComparison.Ordinal);
                var taskPath = (idx > 0 ? rest[..idx] : rest).Trim();
                if (!string.IsNullOrWhiteSpace(taskPath) && !list.Any(x => x.Kind == SourceTargetKind.Task && x.Id == taskPath))
                    list.Add(new SourceTarget { Kind = SourceTargetKind.Task, Id = taskPath });
            }
            else if (line.StartsWith("[СЛУЖБА] ", StringComparison.Ordinal))
            {
                var rest = line["[СЛУЖБА] ".Length..];
                int idx = rest.IndexOf(" (", StringComparison.Ordinal);
                var svcName = (idx > 0 ? rest[..idx] : rest).Trim();
                if (!string.IsNullOrWhiteSpace(svcName) && !list.Any(x => x.Kind == SourceTargetKind.Service && x.Id.Equals(svcName, StringComparison.OrdinalIgnoreCase)))
                    list.Add(new SourceTarget { Kind = SourceTargetKind.Service, Id = svcName });
            }
            else if (line.StartsWith("[АВТОЗАГРУЗКА] ", StringComparison.Ordinal))
            {
                var rest = line["[АВТОЗАГРУЗКА] ".Length..];
                var parts = rest.Split(" -> ", 2, StringSplitOptions.TrimEntries);
                var loc = parts[0];
                var val = parts.Length > 1 ? parts[1].Trim('"') : "";
                if (!string.IsNullOrWhiteSpace(loc) && !list.Any(x => x.Kind == SourceTargetKind.Autorun && x.Id == loc && x.Extra == val))
                    list.Add(new SourceTarget { Kind = SourceTargetKind.Autorun, Id = loc, Extra = val });
            }
        }

        return list;
    }

    private void TargetsCombo_SelectionChanged(object sender, SelectionChangedEventArgs e) => RefreshCurrentTarget();

    private void RefreshCurrentTarget()
    {
        if (TargetsCombo.SelectedItem is not SourceTarget target) return;

        SystemWarningBanner.Visibility = Visibility.Collapsed;
        TaskControlsPanel.Visibility = Visibility.Collapsed;
        ServiceControlsPanel.Visibility = Visibility.Collapsed;
        AutorunControlsPanel.Visibility = Visibility.Collapsed;

        switch (target.Kind)
        {
            case SourceTargetKind.Task:
                LoadTaskDetails(target.Id);
                break;
            case SourceTargetKind.Service:
                LoadServiceDetails(target.Id);
                break;
            case SourceTargetKind.Autorun:
                LoadAutorunDetails(target);
                break;
        }
    }

    private void LoadTaskDetails(string taskPath)
    {
        TaskControlsPanel.Visibility = Visibility.Visible;
        try
        {
            using var ts = new TaskService();
            var task = ts.GetTask(taskPath);
            if (task == null)
            {
                DetailsBox.Text = Loc.IsRussian
                    ? $"Задача не найдена (возможно, уже удалена):\n{taskPath}"
                    : $"Task not found (may have been deleted):\n{taskPath}";
                ToggleTaskBtn.IsEnabled = false;
                return;
            }

            ToggleTaskBtn.IsEnabled = true;
            ToggleTaskBtn.Content = task.Enabled
                ? (Loc.IsRussian ? "Отключить задачу" : "Disable task")
                : (Loc.IsRussian ? "Включить задачу" : "Enable task");

            var triggers = string.Join(", ", task.Definition.Triggers.Select(t => t.ToString(CultureInfo.CurrentCulture)));
            var actions = string.Join("\n", task.Definition.Actions.OfType<ExecAction>().Select(a => $"{a.Path} {a.Arguments}".Trim()));
            var nextRun = task.NextRunTime == DateTime.MinValue ? "—" : task.NextRunTime.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.CurrentCulture);
            var lastRun = task.LastRunTime.ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.CurrentCulture);

            DetailsBox.Text = Loc.IsRussian
                ? $"""
                  Путь:       {task.Path}
                  Состояние:  {(task.Enabled ? "Включена" : "Отключена")} ({task.State})
                  Посл. пуск: {lastRun}
                  След. пуск: {nextRun}
                  Триггеры:   {triggers}
                  Действие:   {actions}
                  """
                : $"""
                  Path:       {task.Path}
                  State:      {(task.Enabled ? "Enabled" : "Disabled")} ({task.State})
                  Last run:   {lastRun}
                  Next run:   {nextRun}
                  Triggers:   {triggers}
                  Action:     {actions}
                  """;
        }
        catch (Exception ex)
        {
            DetailsBox.Text = ex.Message;
            ToggleTaskBtn.IsEnabled = false;
        }
    }

    private void LoadServiceDetails(string serviceName)
    {
        ServiceControlsPanel.Visibility = Visibility.Visible;

        if (CoreWindowsServices.Contains(serviceName))
        {
            SystemWarningBanner.Visibility = Visibility.Visible;
            SystemWarningText.Text = Loc.IsRussian
                ? $"Внимание: «{serviceName}» — системная служба Windows. Отключать её не рекомендуется: если через неё качает сторонняя программа (например, Chrome/Edge через BITS), лучше отключить задачу самой программы в Планировщике."
                : $"Warning: '{serviceName}' is a core Windows service. Disabling it is not recommended; if a third-party app uses it (e.g. via BITS), disable that app's Scheduled Task instead.";
        }

        try
        {
            using var obj = new ManagementObject($"Win32_Service.Name='{serviceName.Replace("'", "''", StringComparison.Ordinal)}'");
            obj.Get();

            var display = obj["DisplayName"]?.ToString() ?? serviceName;
            var state = obj["State"]?.ToString() ?? "";
            var startMode = obj["StartMode"]?.ToString() ?? "";
            var pathName = obj["PathName"]?.ToString() ?? "";
            var desc = obj["Description"]?.ToString() ?? "";

            bool isRunning = state.Equals("Running", StringComparison.OrdinalIgnoreCase);
            StartStopServiceBtn.Content = isRunning
                ? (Loc.IsRussian ? "Остановить" : "Stop")
                : (Loc.IsRussian ? "Запустить" : "Start");

            var normMode = startMode.Equals("Auto", StringComparison.OrdinalIgnoreCase) ? "Automatic" : startMode;
            foreach (ComboBoxItem item in ServiceStartModeCombo.Items)
            {
                if (string.Equals(item.Tag?.ToString(), normMode, StringComparison.OrdinalIgnoreCase))
                {
                    ServiceStartModeCombo.SelectedItem = item;
                    break;
                }
            }

            DetailsBox.Text = Loc.IsRussian
                ? $"""
                  Служба:       {serviceName} ({display})
                  Состояние:    {state}
                  Тип запуска:  {startMode}
                  Исполнение:   {pathName}
                  Реестр:       HKLM\SYSTEM\CurrentControlSet\Services\{serviceName}

                  {desc}
                  """
                : $"""
                  Service:      {serviceName} ({display})
                  State:        {state}
                  Start mode:   {startMode}
                  Binary:       {pathName}
                  Registry:     HKLM\SYSTEM\CurrentControlSet\Services\{serviceName}

                  {desc}
                  """;
        }
        catch (Exception ex)
        {
            DetailsBox.Text = ex.Message;
        }
    }

    private void LoadAutorunDetails(SourceTarget target)
    {
        AutorunControlsPanel.Visibility = Visibility.Visible;
        bool isRegistry = target.Id.StartsWith("HK", StringComparison.OrdinalIgnoreCase);

        OpenAutorunLocationBtn.Content = isRegistry
            ? (Loc.IsRussian ? "Открыть в Редакторе реестра" : "Open in Registry Editor")
            : (Loc.IsRussian ? "Открыть папку Автозагрузки" : "Open Startup Folder");

        DetailsBox.Text = Loc.IsRussian
            ? $"Расположение: {target.Id}\nПараметр:     {target.Extra}"
            : $"Location: {target.Id}\nEntry:    {target.Extra}";
    }

    private void ToggleTask_Click(object sender, RoutedEventArgs e)
    {
        if (TargetsCombo.SelectedItem is not SourceTarget target) return;

        try
        {
            bool desiredState;
            using (var ts = new TaskService())
            {
                var task = ts.GetTask(target.Id);
                if (task == null) return;

                desiredState = !task.Enabled;
                task.Enabled = desiredState;
            }

            using (var verifyTs = new TaskService())
            {
                var verified = verifyTs.GetTask(target.Id);
                if (verified != null && verified.Enabled != desiredState)
                {
                    var psi = new ProcessStartInfo("schtasks.exe")
                    {
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    };
                    psi.ArgumentList.Add("/Change");
                    psi.ArgumentList.Add("/TN");
                    psi.ArgumentList.Add(target.Id);
                    psi.ArgumentList.Add(desiredState ? "/ENABLE" : "/DISABLE");

                    using var p = Process.Start(psi);
                    if (p != null)
                    {
                        var err = p.StandardError.ReadToEnd();
                        p.WaitForExit(3000);
                        if (p.ExitCode != 0 && !string.IsNullOrWhiteSpace(err))
                        {
                            MessageBox.Show(
                                (Loc.IsRussian ? "Не удалось изменить состояние задачи:\n" : "Failed to change task state:\n") + err.Trim(),
                                "NetDiskWatch", MessageBoxButton.OK, MessageBoxImage.Warning);
                        }
                    }
                }
            }

            RefreshCurrentTarget();
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                (Loc.IsRussian ? "Не удалось изменить состояние задачи (возможно, защищена системой):\n" : "Failed to modify task:\n") + ex.Message,
                "NetDiskWatch", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void StartStopService_Click(object sender, RoutedEventArgs e)
    {
        if (TargetsCombo.SelectedItem is not SourceTarget target) return;

        try
        {
            using var obj = new ManagementObject($"Win32_Service.Name='{target.Id.Replace("'", "''", StringComparison.Ordinal)}'");
            obj.Get();
            var state = obj["State"]?.ToString() ?? "";
            bool isRunning = state.Equals("Running", StringComparison.OrdinalIgnoreCase);

            var res = obj.InvokeMethod(isRunning ? "StopService" : "StartService", null);
            uint code = res != null ? Convert.ToUInt32(res, CultureInfo.InvariantCulture) : 0;
            if (code != 0)
            {
                MessageBox.Show(
                                    Loc.IsRussian
                                        ? string.Create(CultureInfo.CurrentCulture, $"Служба вернула код: {code} (возможно, защищена системой или занята).")
                                        : string.Create(CultureInfo.CurrentCulture, $"Service returned code: {code}"),
                                    "NetDiskWatch", MessageBoxButton.OK, MessageBoxImage.Warning);
            }

            System.Threading.Thread.Sleep(400);
            RefreshCurrentTarget();
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "NetDiskWatch", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void ApplyServiceMode_Click(object sender, RoutedEventArgs e)
    {
        if (TargetsCombo.SelectedItem is not SourceTarget target) return;
        if (ServiceStartModeCombo.SelectedItem is not ComboBoxItem item || item.Tag is not string mode) return;

        try
        {
            using var obj = new ManagementObject($"Win32_Service.Name='{target.Id.Replace("'", "''", StringComparison.Ordinal)}'");
            var res = obj.InvokeMethod("ChangeStartMode", new object[] { mode });
            uint code = res != null ? Convert.ToUInt32(res, CultureInfo.InvariantCulture) : 0;
            if (code != 0)
            {
                MessageBox.Show(
                                    Loc.IsRussian
                                        ? string.Create(CultureInfo.CurrentCulture, $"Не удалось сменить тип запуска (код: {code}).")
                                        : string.Create(CultureInfo.CurrentCulture, $"Failed to change startup mode (code: {code})."),
                                    "NetDiskWatch", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            RefreshCurrentTarget();
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "NetDiskWatch", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OpenNativeSnapin_Click(object sender, RoutedEventArgs e)
    {
        if (TargetsCombo.SelectedItem is not SourceTarget target) return;

        Clipboard.SetText(target.Id);
        var exe = target.Kind == SourceTargetKind.Task ? "taskschd.msc" : "services.msc";
        Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true });
    }

    private void OpenAutorun_Click(object sender, RoutedEventArgs e)
    {
        if (TargetsCombo.SelectedItem is not SourceTarget target) return;

        if (target.Id.StartsWith("HKLM\\", StringComparison.OrdinalIgnoreCase) ||
            target.Id.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase))
        {
            var fullKey = target.Id.StartsWith("HKLM\\", StringComparison.OrdinalIgnoreCase)
                ? "HKEY_LOCAL_MACHINE\\" + target.Id["HKLM\\".Length..]
                : "HKEY_CURRENT_USER\\" + target.Id["HKCU\\".Length..];

            try
            {
                Registry.SetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Applets\Regedit", "LastKey", fullKey);
                Process.Start(new ProcessStartInfo("regedit.exe") { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "Regedit", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
        else
        {
            var folder = target.Id.Contains("All Users", StringComparison.OrdinalIgnoreCase)
                ? Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
                : Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            if (Directory.Exists(folder))
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{folder}\"") { UseShellExecute = true });
        }
    }
}