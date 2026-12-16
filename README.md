# NetDiskWatch

A lightweight, driverless Windows 10/11 background monitor that tracks what programs are downloading data from the Internet, where they write files on disk, what trigger launched them, and whether any traffic hits flagged domains or IPs.

Built to hunt down hidden background updaters and silent SSD space eaters.

<img width="1243" height="1101" alt="3_en" src="https://github.com/user-attachments/assets/f46904dd-9f96-46ea-9ed5-9c01fc2d7595" />

## Features
- **Driverless Real-Time ETW Monitoring:** captures incoming TCP/UDP (IPv4/IPv6) traffic, disk writes, DNS queries, and BITS transfers via built-in Windows ETW.
- **Trigger & Source Attribution:** detects Windows Services (including specific services inside `svchost.exe` such as `BITS`, `DoSvc`, `wuauserv`), Task Scheduler jobs, Registry/Startup autoruns, BITS client callers, parent process, and process user account (`SYSTEM` / user).
- **Direct Source Control:** right-click (or use the bottom buttons) to inspect and disable a Scheduled Task, change a Windows Service startup mode, or jump straight to an autorun key in Registry Editor.
- **Dynamic Context Inspector:** displays BITS URLs/callers when active, flagged feed hits, or binary metadata (`FileDescription`, version, size, modified date, `SHA-256`, untruncated triggers, and top output folders).
- **Multi-Provider Hash & Online Lookup:** check an executable's `SHA-256` on Kaspersky OpenTIP (auto-copies hash to clipboard), MetaDefender (OPSWAT), Hybrid Analysis, MalwareBazaar, or VirusTotal, or search the process/task online.
- **Color-Coded Threat & Telemetry Feeds:** local offline matching (`ReadOnlySpan` + 64-bit FNV-1a hashes) against customizable IP, CIDR, domain, and hosts lists (Feodo Tracker, HaGeZi TIF, Spamhaus DROP, optional StevenBlack) with per-feed highlight colors and slide-in alerts.
- **Interactive Histogram & SQLite History:** filter by time range, trigger source, minimum size (`100 KB` – `100 MB`), search query, or browser exclusion (`settings.json`); click any histogram bar to isolate that interval; auto-compress older slices by hour.
- **Windows 11 Fluent UI & Localization:** Light, Dark, System, and Classic fallback themes; English and Russian UI (auto-detected or switchable live).

## Requirements
- Windows 10 / Windows 11 (`x64`)
- Administrator privileges (required by Windows for kernel ETW network & file tracing)
- [.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/10.0) *(if using the compact Framework-dependent release)*

## Build from Source
1. Open `NetDiskWatch.slnx` in Visual Studio 2022/2026 (with `.NET 10` desktop workload).
2. Restore NuGet packages (`Microsoft.Diagnostics.Tracing.TraceEvent`, `TaskScheduler`, `System.Management`, `Microsoft.Data.Sqlite`).
3. Build (`Ctrl+Shift+B`) or Publish (`Release`, `win-x64`).

## Support
If NetDiskWatch saved you time or SSD space, you can support the author here:
- [Boosty](https://boosty.to/skygliderus/donate)

## License
MIT License — see [LICENSE](LICENSE).
