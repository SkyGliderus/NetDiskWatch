using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.TaskScheduler;

namespace NetDiskWatch;

public sealed class AttributionInspector
{
    private const string OwnAutostartTaskName = "NetDiskWatch_Autostart";

    private sealed record ServiceEntry(string Name, string DisplayName, string StartMode, string PathName, int ProcessId);
    private sealed record TaskEntry(string TaskPath, bool Enabled, string Triggers, string ExePath, string Arguments);
    private sealed record AutorunEntry(string Location, string ValueName, string Command);

    private readonly object _sync = new();
    private List<ServiceEntry> _services = new();
    private List<TaskEntry> _tasks = new();
    private List<AutorunEntry> _autoruns = new();
    private DateTime _lastSnapshot = DateTime.MinValue;

    public AttributionResult InspectProcess(int pid, int parentPid, string? knownCommandLine, string? explicitExePath = null, string? explicitUser = null)
    {
        EnsureFreshSnapshot();

        var result = new AttributionResult();
        var exePath = !string.IsNullOrWhiteSpace(explicitExePath)
            ? explicitExePath
            : GetFullProcessPath(pid);

        if (string.IsNullOrWhiteSpace(exePath) && !string.IsNullOrWhiteSpace(knownCommandLine))
            exePath = ExtractExecutableFromCommandLine(knownCommandLine);

        result.ExePath = exePath ?? "";
        result.ProcessUser = !string.IsNullOrWhiteSpace(explicitUser) ? explicitUser : GetProcessUser(pid);

        if (!string.IsNullOrWhiteSpace(result.ExePath) && File.Exists(result.ExePath))
        {
            try
            {
                var info = FileVersionInfo.GetVersionInfo(result.ExePath);
                result.Publisher = info.CompanyName?.Trim() ?? "";
                result.Description = info.FileDescription?.Trim() ?? "";
            }
            catch { }
        }

        if (parentPid > 0)
        {
            var parentPath = GetFullProcessPath(parentPid);
            var parentName = !string.IsNullOrWhiteSpace(parentPath)
                ? Path.GetFileName(parentPath)
                : TryGetProcessName(parentPid);

            if (!string.IsNullOrWhiteSpace(parentName))
                result.ParentInfo = string.Create(CultureInfo.InvariantCulture, $"{parentName} (PID: {parentPid})");
        }

        List<ServiceEntry> services;
        List<TaskEntry> tasks;
        List<AutorunEntry> autoruns;

        lock (_sync)
        {
            services = _services;
            tasks = _tasks;
            autoruns = _autoruns;
        }

        // 1. Службы Windows
        var matchedServices = services.Where(s => s.ProcessId > 0 && s.ProcessId == pid).ToList();

        if (matchedServices.Count == 0 && !string.IsNullOrWhiteSpace(knownCommandLine))
        {
            var svcArg = ExtractSvchostServiceArg(knownCommandLine);
            if (!string.IsNullOrWhiteSpace(svcArg))
            {
                var byName = services.FirstOrDefault(s => s.Name.Equals(svcArg, StringComparison.OrdinalIgnoreCase));
                if (byName != null)
                    matchedServices.Add(byName);
            }
        }

        if (matchedServices.Count == 0 && !string.IsNullOrWhiteSpace(result.ExePath))
        {
            var fileName = Path.GetFileName(result.ExePath);
            if (!fileName.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
            {
                matchedServices.AddRange(services.Where(s =>
                    PathsMatch(ExtractExecutableFromCommandLine(s.PathName), result.ExePath)));
            }
        }

        foreach (var svc in matchedServices.DistinctBy(s => s.Name))
        {
            result.PrimarySourceType = "Служба";
            result.Findings.Add(
                $"[СЛУЖБА] {svc.Name} ({svc.DisplayName}) | Тип запуска: {svc.StartMode} | Реестр: HKLM\\SYSTEM\\CurrentControlSet\\Services\\{svc.Name}");
        }

        // 2. Планировщик заданий
        if (!string.IsNullOrWhiteSpace(result.ExePath))
        {
            var matchedTasks = tasks
                .Where(t => PathsMatch(t.ExePath, result.ExePath))
                .ToList();

            foreach (var t in matchedTasks.Take(5))
            {
                if (result.PrimarySourceType is "Вручную" or "Вручную / Внутр.")
                    result.PrimarySourceType = "Планировщик";

                var state = t.Enabled ? "Вкл" : "Откл";
                result.Findings.Add(
                    $"[ПЛАНИРОВЩИК] {t.TaskPath} ({state}, триггер: {t.Triggers}) -> {t.ExePath} {t.Arguments}".Trim());
            }
        }

        // 3. Автозагрузка в реестре и папке Startup
        if (!string.IsNullOrWhiteSpace(result.ExePath))
        {
            var matchedAutoruns = autoruns
                .Where(a => PathsMatch(ExtractExecutableFromCommandLine(a.Command), result.ExePath))
                .ToList();

            foreach (var a in matchedAutoruns)
            {
                if (result.PrimarySourceType is "Вручную" or "Вручную / Внутр.")
                    result.PrimarySourceType = "Автозагрузка";

                result.Findings.Add($"[АВТОЗАГРУЗКА] {a.Location} -> \"{a.ValueName}\"");
            }
        }

        if (result.Findings.Count == 0)
        {
            result.Findings.Add(AttributionFormatter.LegacyManualMarker);
        }

        return result;
    }

    public Dictionary<string, string> ReadWindowsDnsCache()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\StandardCimv2",
                "SELECT Entry, Data FROM MSFT_DNSClientCache");

            using var results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    var entry = obj["Entry"]?.ToString()?.Trim('.');
                    var data = obj["Data"]?.ToString()?.Trim();
                    if (!string.IsNullOrWhiteSpace(entry) && !string.IsNullOrWhiteSpace(data))
                        map[data] = entry;
                }
            }
        }
        catch { }
        return map;
    }

    public static bool IsOwnAutostartEnabled()
    {
        try
        {
            using var ts = new TaskService();
            return ts.RootFolder.Tasks.Any(t => t.Name.Equals(OwnAutostartTaskName, StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return false;
        }
    }

    public static void SetOwnAutostart(bool enable)
    {
        using var ts = new TaskService();
        if (!enable)
        {
            ts.RootFolder.DeleteTask(OwnAutostartTaskName, exceptionOnNotExists: false);
            return;
        }

        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
            return;

        var td = ts.NewTask();
        td.RegistrationInfo.Description = "Автозапуск монитора скачиваний NetDiskWatch (с правами администратора, без окна UAC)";
        td.Principal.RunLevel = TaskRunLevel.Highest;
        td.Triggers.Add(new LogonTrigger());
        td.Settings.DisallowStartIfOnBatteries = false;
        td.Settings.StopIfGoingOnBatteries = false;
        td.Settings.ExecutionTimeLimit = TimeSpan.Zero;
        td.Actions.Add(new ExecAction(exePath, "--minimized", Path.GetDirectoryName(exePath)));

        ts.RootFolder.RegisterTaskDefinition(OwnAutostartTaskName, td);
    }

    private void EnsureFreshSnapshot()
    {
        lock (_sync)
        {
            if ((DateTime.UtcNow - _lastSnapshot).TotalSeconds < 60 && _tasks.Count > 0)
                return;

            _services = LoadServices();
            _tasks = LoadScheduledTasks();
            _autoruns = LoadAutoruns();
            _lastSnapshot = DateTime.UtcNow;
        }
    }

    private static List<ServiceEntry> LoadServices()
    {
        var list = new List<ServiceEntry>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT Name, DisplayName, StartMode, PathName, ProcessId FROM Win32_Service");

            using var results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    var name = obj["Name"]?.ToString() ?? "";
                    var display = obj["DisplayName"]?.ToString() ?? "";
                    var startMode = obj["StartMode"]?.ToString() ?? "";
                    var pathName = obj["PathName"]?.ToString() ?? "";
                    var pid = obj["ProcessId"] != null ? Convert.ToInt32(obj["ProcessId"], CultureInfo.InvariantCulture) : 0;

                    if (!string.IsNullOrWhiteSpace(name))
                        list.Add(new ServiceEntry(name, display, startMode, pathName, pid));
                }
            }
        }
        catch { }
        return list;
    }

    private static List<TaskEntry> LoadScheduledTasks()
    {
        var list = new List<TaskEntry>();
        try
        {
            using var ts = new TaskService();
            TraverseFolder(ts.RootFolder, list);
        }
        catch { }
        return list;
    }

    private static void TraverseFolder(TaskFolder folder, List<TaskEntry> list)
    {
        try
        {
            foreach (var task in folder.Tasks)
            {
                try
                {
                    var triggers = task.Definition.Triggers.Count > 0
                        ? string.Join(", ", task.Definition.Triggers.Select(t => t.TriggerType.ToString()).Distinct())
                        : "Без триггера";

                    foreach (var action in task.Definition.Actions)
                    {
                        if (action is ExecAction exec && !string.IsNullOrWhiteSpace(exec.Path))
                        {
                            list.Add(new TaskEntry(
                                task.Path,
                                task.Enabled,
                                triggers,
                                NormalizePath(exec.Path),
                                exec.Arguments ?? ""));
                        }
                    }
                }
                catch { }
            }

            foreach (var sub in folder.SubFolders)
                TraverseFolder(sub, list);
        }
        catch { }
    }

    private static List<AutorunEntry> LoadAutoruns()
    {
        var list = new List<AutorunEntry>();
        ReadRunKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", list);
        ReadRunKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", list);
        ReadRunKey(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", list);
        ReadRunKey(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", list);
        ReadRunKey(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", list);

        ReadStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "Папка Автозагрузка (User)", list);
        ReadStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Папка Автозагрузка (All Users)", list);
        return list;
    }

    private static void ReadRunKey(RegistryKey root, string subKeyPath, string label, List<AutorunEntry> list)
    {
        try
        {
            using var key = root.OpenSubKey(subKeyPath, false);
            if (key == null) return;

            foreach (var valueName in key.GetValueNames())
            {
                var val = key.GetValue(valueName)?.ToString();
                if (!string.IsNullOrWhiteSpace(val))
                    list.Add(new AutorunEntry(label, valueName, val));
            }
        }
        catch { }
    }

    private static void ReadStartupFolder(string folderPath, string label, List<AutorunEntry> list)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath)) return;
            foreach (var file in Directory.GetFiles(folderPath))
                list.Add(new AutorunEntry(label, Path.GetFileName(file), file));
        }
        catch { }
    }

    private static string? ExtractSvchostServiceArg(string cmd)
    {
        var parts = cmd.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length - 1; i++)
        {
            if (parts[i].Equals("-s", StringComparison.OrdinalIgnoreCase))
                return parts[i + 1].Trim('"', ',');
        }
        return null;
    }

    private static string ExtractExecutableFromCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return "";
        var trimmed = commandLine.Trim();

        if (trimmed.StartsWith('"'))
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 1)
                return NormalizePath(trimmed[1..endQuote]);
        }

        var exeIdx = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0)
            return NormalizePath(trimmed[..(exeIdx + 4)]);

        var firstSpace = trimmed.IndexOf(' ', StringComparison.Ordinal);
        return NormalizePath(firstSpace > 0 ? trimmed[..firstSpace] : trimmed);
    }

    private static string NormalizePath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return "";
        var clean = Environment.ExpandEnvironmentVariables(rawPath.Trim().Trim('"'));
        try { return Path.GetFullPath(clean); }
        catch { return clean; }
    }

    private static bool PathsMatch(string? a, string? b)
    {
        if (string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b)) return false;
        return NormalizePath(a).Equals(NormalizePath(b), StringComparison.OrdinalIgnoreCase);
    }

    private static string TryGetProcessName(int pid)
    {
        try { return Process.GetProcessById(pid).ProcessName; }
        catch { return ""; }
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenUser = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_USER
    {
        public SID_AND_ATTRIBUTES User;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, int dwFlags, [Out] char[] lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

    public static string GetFullProcessPath(int pid)
    {
        if (pid <= 4) return "";
        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return "";

        try
        {
            var buffer = new char[1024];
            int size = buffer.Length;
            if (QueryFullProcessImageName(handle, 0, buffer, ref size))
                return new string(buffer, 0, size);
        }
        finally
        {
            CloseHandle(handle);
        }
        return "";
    }

    public static string GetProcessUser(int pid)
    {
        if (pid <= 4) return "NT AUTHORITY\\SYSTEM";
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero) return "";

        IntPtr hToken = IntPtr.Zero;
        IntPtr buffer = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(hProc, TOKEN_QUERY, out hToken))
                return "";

            GetTokenInformation(hToken, TokenUser, IntPtr.Zero, 0, out int len);
            if (len <= 0) return "";

            buffer = Marshal.AllocHGlobal(len);
            if (!GetTokenInformation(hToken, TokenUser, buffer, len, out _))
                return "";

            var tokenUser = Marshal.PtrToStructure<TOKEN_USER>(buffer);
            var sid = new SecurityIdentifier(tokenUser.User.Sid);
            return sid.Translate(typeof(NTAccount)).Value;
        }
        catch
        {
            return "";
        }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            if (hToken != IntPtr.Zero) CloseHandle(hToken);
            CloseHandle(hProc);
        }
    }
}