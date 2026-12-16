using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

namespace NetDiskWatch;

public sealed partial class App : Application, IDisposable
{
    public const string SupportUrl = "https://boosty.to/skygliderus/donate";

    private const string MutexName = @"Local\NetDiskWatch_SingleInstance_Mutex";
    private const string WakeEventName = @"Local\NetDiskWatch_WakeWindow_Event";

    private Mutex? _instanceMutex;
    public static EventWaitHandle? WakeEvent { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        _instanceMutex = new Mutex(true, MutexName, out bool createdNew);
        if (!createdNew)
        {
            try
            {
                using var wake = EventWaitHandle.OpenExisting(WakeEventName);
                wake.Set();
            }
            catch { }

            Shutdown();
            return;
        }

        WakeEvent = new EventWaitHandle(false, EventResetMode.AutoReset, WakeEventName);

        base.OnStartup(e);
        var settings = new SettingsService();
        Loc.ApplyLanguage(settings.Current.LanguagePreference);
        ThemeHelper.ApplyTheme(settings.Current.ThemePreference);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        Dispose();
        base.OnExit(e);
    }

    public void Dispose()
    {
        WakeEvent?.Dispose();
        WakeEvent = null;
        if (_instanceMutex != null)
        {
            try { _instanceMutex.ReleaseMutex(); } catch { }
            _instanceMutex.Dispose();
            _instanceMutex = null;
        }
    }
}

public static class Loc
{
    public static bool IsRussian { get; private set; }

    public static void ApplyLanguage(string? preference)
    {
        var pref = string.IsNullOrWhiteSpace(preference) ? "Auto" : preference;
        IsRussian = pref.Equals("ru", StringComparison.OrdinalIgnoreCase) ||
                    (pref.Equals("Auto", StringComparison.OrdinalIgnoreCase) &&
                     CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("ru", StringComparison.OrdinalIgnoreCase));

        if (Application.Current == null) return;

        var sourceUri = new Uri(IsRussian ? "Strings.ru.xaml" : "Strings.en.xaml", UriKind.Relative);
        var merged = Application.Current.Resources.MergedDictionaries;

        var existing = merged.FirstOrDefault(d => d.Source != null && d.Source.OriginalString.Contains("Strings.", StringComparison.OrdinalIgnoreCase));
        if (existing != null)
            merged.Remove(existing);

        merged.Add(new ResourceDictionary { Source = sourceUri });
    }

    public static string Get(string key) =>
        Application.Current?.TryFindResource(key) as string ?? key;

    public static string Format(string key, params object[] args)
    {
        var fmt = Get(key);
        try { return string.Format(CultureInfo.CurrentCulture, fmt, args); }
        catch { return fmt; }
    }
}

public static class ThemeHelper
{
    private static BitmapSource? _cachedWindowIcon;
    private static System.Drawing.Icon? _cachedTrayIcon;

    public static bool IsFluentActive { get; private set; }
    public static bool IsDarkActive { get; private set; }

    public static void ApplyTheme(string? preference)
    {
        var pref = string.IsNullOrWhiteSpace(preference) ? "System" : preference;
        ThemeMode targetMode = pref switch
        {
            "Light" => ThemeMode.Light,
            "Dark" => ThemeMode.Dark,
            "Classic" => ThemeMode.None,
            _ => ThemeMode.System
        };

        ThemeMode actualMode;
        try
        {
            Application.Current.ThemeMode = targetMode;
            actualMode = Application.Current.ThemeMode;
        }
        catch
        {
            try { Application.Current.ThemeMode = ThemeMode.None; } catch { }
            actualMode = ThemeMode.None;
        }

        IsFluentActive = actualMode != ThemeMode.None;
        IsDarkActive = IsFluentActive && (
            actualMode == ThemeMode.Dark ||
            (actualMode == ThemeMode.System && IsWindowsDarkMode()));

        UpdateBrushes(IsDarkActive);
    }

    private static bool IsWindowsDarkMode()
    {
        try
        {
            var val = Registry.GetValue(
                @"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "AppsUseLightTheme", 1);
            return val is int i && i == 0;
        }
        catch
        {
            return false;
        }
    }

    private static void UpdateBrushes(bool dark)
    {
        var res = Application.Current.Resources;
        if (dark)
        {
            SetBrush(res, "AppWindowBg", "#1F1F1F");
            SetBrush(res, "AppCardBg", "#2B2B2B");
            SetBrush(res, "AppCardBorder", "#3D3D3D");
            SetBrush(res, "AppTextPrimary", "#F3F3F3");
            SetBrush(res, "AppTextMuted", "#A6ACB5");
            SetBrush(res, "AppGridAltBg", "#313131");
            SetBrush(res, "AppGridLine", "#3B3B3B");
            SetBrush(res, "AppFilesBg", "#2D2A22");
            SetBrush(res, "AppFilesBorder", "#4A4332");
            SetBrush(res, "AppSubPanelBg", "#242424");
            SetBrush(res, "AppBarZero", "#3A3D42");

            SetBrush(res, "ThreatRedBg", "#4A2326");
            SetBrush(res, "ThreatYellowBg", "#463E1E");
            SetBrush(res, "ThreatOrangeBg", "#4B321F");
            SetBrush(res, "ThreatPurpleBg", "#3B294E");
        }
        else
        {
            SetBrush(res, "AppWindowBg", "#F3F4F6");
            SetBrush(res, "AppCardBg", "#FFFFFF");
            SetBrush(res, "AppCardBorder", "#DCDFE4");
            SetBrush(res, "AppTextPrimary", "#1F2328");
            SetBrush(res, "AppTextMuted", "#59636E");
            SetBrush(res, "AppGridAltBg", "#FAFBFD");
            SetBrush(res, "AppGridLine", "#ECEEF2");
            SetBrush(res, "AppFilesBg", "#FFFDF5");
            SetBrush(res, "AppFilesBorder", "#E6D8B5");
            SetBrush(res, "AppSubPanelBg", "#F8F9FA");
            SetBrush(res, "AppBarZero", "#E1E4E8");

            SetBrush(res, "ThreatRedBg", "#FDE8E8");
            SetBrush(res, "ThreatYellowBg", "#FEF7D6");
            SetBrush(res, "ThreatOrangeBg", "#FDEFE0");
            SetBrush(res, "ThreatPurpleBg", "#F1E8FC");
        }
    }

    private static void SetBrush(ResourceDictionary res, string key, string hex)
    {
        var color = (Color)ColorConverter.ConvertFromString(hex);
        res[key] = new SolidColorBrush(color);
    }

    public static void ApplyWindowIcon(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        try
        {
            _cachedWindowIcon ??= LoadWindowIcon();
            if (_cachedWindowIcon != null)
                window.Icon = _cachedWindowIcon;
        }
        catch { }
    }

    public static System.Drawing.Icon GetTrayIcon()
    {
        if (_cachedTrayIcon != null) return _cachedTrayIcon;
        try
        {
            var exe = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(exe) && File.Exists(exe))
            {
                _cachedTrayIcon = System.Drawing.Icon.ExtractAssociatedIcon(exe);
                if (_cachedTrayIcon != null) return _cachedTrayIcon;
            }
        }
        catch { }
        return System.Drawing.SystemIcons.Shield;
    }

    private static BitmapSource? LoadWindowIcon()
    {
        var icon = GetTrayIcon();
        return Imaging.CreateBitmapSourceFromHIcon(
            icon.Handle,
            Int32Rect.Empty,
            BitmapSizeOptions.FromEmptyOptions());
    }
}