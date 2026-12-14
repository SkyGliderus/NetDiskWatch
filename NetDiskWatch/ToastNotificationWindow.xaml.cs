using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;

namespace NetDiskWatch;

public partial class ToastNotificationWindow : Window
{
    private static readonly List<ToastNotificationWindow> ActiveToasts = new();

    private readonly Action _onClickAction;
    private readonly DispatcherTimer _closeTimer;
    private bool _isClosing;

    private ToastNotificationWindow(ToastAlertEventArgs args, Action onClickAction)
    {
        InitializeComponent();
        _onClickAction = onClickAction;

        TitleText.Text = args.Title;
        MessageText.Text = args.Message;

        var stripeHex = args.ColorType switch
        {
            "Red" => "#D13438",
            "Yellow" => "#C19C00",
            "Orange" => "#CA5010",
            "Purple" => "#8764B8",
            _ => "#0078D4"
        };
        AccentStripe.Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString(stripeHex));

        _closeTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(8) };
        _closeTimer.Tick += (_, _) =>
        {
            if (!IsMouseOver)
                CloseAnimated();
        };

        Loaded += OnLoaded;
        Closed += (_, _) => ActiveToasts.Remove(this);
    }

    public static void ShowToast(ToastAlertEventArgs args, Action onClickAction)
    {
        if (Application.Current == null) return;

        // Не плодим больше 3 уведомлений одновременно
        while (ActiveToasts.Count >= 3)
        {
            var oldest = ActiveToasts[0];
            ActiveToasts.RemoveAt(0);
            oldest.Close();
        }

        var toast = new ToastNotificationWindow(args, onClickAction);
        ActiveToasts.Add(toast);
        toast.Show();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        var area = SystemParameters.WorkArea;
        double targetLeft = area.Right - Width - 12;

        // Считаем смещение вверх, чтобы уведомления не перекрывали друг друга
        double stackedHeight = ActiveToasts
            .Where(t => t != this && t.IsLoaded)
            .Sum(t => t.ActualHeight + 4);

        Top = Math.Max(area.Top + 12, area.Bottom - ActualHeight - 12 - stackedHeight);
        Left = area.Right + 20;

        var slideIn = new DoubleAnimation
        {
            From = area.Right + 20,
            To = targetLeft,
            Duration = TimeSpan.FromMilliseconds(260),
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        BeginAnimation(LeftProperty, slideIn);

        _closeTimer.Start();
    }

    private void CloseAnimated()
    {
        if (_isClosing) return;
        _isClosing = true;
        _closeTimer.Stop();

        var fadeOut = new DoubleAnimation
        {
            To = 0,
            Duration = TimeSpan.FromMilliseconds(250)
        };
        fadeOut.Completed += (_, _) => Close();
        BeginAnimation(OpacityProperty, fadeOut);
    }

    private void Card_Click(object sender, MouseButtonEventArgs e)
    {
        _onClickAction();
        CloseAnimated();
    }

    private void CloseBtn_Click(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        CloseAnimated();
    }
}