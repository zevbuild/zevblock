# ZevBlock System State & Active Roadmap 📊

This document reflects the current operational state, implemented features, verified capabilities, and pending tasks in **ZevBlock**.

---

## 🟢 Operational Status (v2026.12.13.16 / Build 33)

| Component / Subsystem | Status | Description |
| :--- | :--- | :--- |
| **Virtual Split DNS Sinkhole** | ✅ Stable | Captures port 53 traffic on `10.254.1.1/32` & `fd00::1/128`. Routes non-DNS traffic directly. |
| **SafeSearch VIP Interception** | ✅ Stable | Enforces strict VIP rewriting for Google, YouTube, Bing, Yahoo, DDG, Brave, Qwant. |
| **Adult CDN Sinks & Sync** | ✅ Stable | Hierarchical suffix matching for hardcoded adult seeds plus 24h Wi-Fi synced open-source feeds (`HaGeZi NSFW`, `StevenBlack Porn`, `OISD NSFW`) cached locally and enforced in Tier 1. |
| **Accounting Screen Exemption** | ✅ Stable | `TrustedAppExemptions` skips plain-text keyword scans in fixed non-browser accounting/finance apps (`XXX` false positives) while preserving URL & DNS guards. |
| **Accessibility URL Scraper** | ✅ Stable | Extracts address bars for 30+ Android browsers via `BrowserUrlExtractor`. |
| **NSFW Content Detector** | ✅ Stable | Multilingual keywords, URL paths, query parameters (`?q=`, `&search_query=`), word-boundary regex. |
| **Settings Anti-Tamper Guard**| ✅ Stable | Intercepts attempts to force-stop or uninstall in `com.android.settings`. |
| **Chat Safeguard** | ✅ Stable | Monitors on-screen explicit text in chat apps; displays throttled 4-second warning toast/heads-up. |
| **Device Admin & Device Owner**| ✅ Stable | Implements `DeviceAdminManager` for anti-tamper, safe boot restriction, and always-on VPN. |
| **TamperLock / Partner Auth** | ✅ Stable | Offline cryptographic HMAC-SHA256 partner QR code verification & unlock mechanism. |
| **Jetpack Compose UI** | ✅ Stable | 4-tab Calm Fortress UI (`Shield`, `Rules`, `Partner`, `Settings`), ISO QR Vault, Guided Setup Sheet, Live DNS Modal, Diagnostic Log Viewer. |
| **In-App Log System** | ✅ Stable | `AppLogger`, rotating `LogStore` (`filesDir/logs/`), privacy redaction, and `LogViewerScreen` with filter/search/export/clear. |
| **Boot Auto-Start** | ✅ Stable | Restarts VPN on system boot (`BootCompletedReceiver`) when unlocked and previously active. |
| **Crash Protection & Updates**| ✅ Stable | `CrashGuardManager` recovery, GitHub Releases OTA auto-fetch/download, SHA-256 & signature verification, and Device Owner `PackageInstaller` self-updates. |
| **Encrypted DoH Upstream** | ✅ Stable | RFC 8484 DNS-over-HTTPS (`DohUpstreamClient`) with pinned family-safe bootstrap IPs and UDP 53 fallback. |
| **Weekly Repository Backup** | ✅ Stable | `scripts/backup.cmd` (`backup.ps1`) creates verified `git bundle --all`, clean `HEAD` zip, optional validated `-DataJson` copy, and SHA-256 `backup-manifest.txt` in `..\zevblock-backups\<YYYY-MM-DD>\` (latest 8 retained). First backup verified `2026-12-29` (main @ `1caac5a`). |

---

## 🛠️ Known Operating Constraints & Requirements

1. **Device Owner Enrollment**:
   - Device Owner capabilities (`DISALLOW_CONFIG_PRIVATE_DNS`, `DISALLOW_SAFE_BOOT`) require ADB command enrollment on an unprovisioned/new device:
     ```bash
     adb shell dpm set-device-owner com.zevbuild.zevblock/.receiver.ShieldDeviceAdminReceiver
     ```
   - If not set as Device Owner, ZevBlock operates in standard Device Admin + Accessibility + VPN mode.
2. **Android 14/15/16 Background & Notification Policies**:
   - Foreground services require specific permissions (`FOREGROUND_SERVICE_SPECIAL_USE`, `FOREGROUND_SERVICE_SYSTEM_EXEMPTED`, `SYSTEM_ALERT_WINDOW`).
   - Battery optimization exemption must be requested in Onboarding to prevent OS killer daemons from terminating `DnsBlockerVpnService`.

---

## 📋 Active Tasks & Backlog for Incoming AI Agents

- [x] **Dynamic Blocklist Syncing**: Implemented cached daily Wi-Fi open-source adult filter syncing (`OpenSourceFilterManager`, `FilterSyncJobService`) for HaGeZi NSFW, StevenBlack Porn, and OISD NSFW without APK upgrades.
- [x] **Enhanced Telemetry Visualization**: Added 7-day per-category breakdown (`ProtectionStatsManager.get7DaySummary()` + Dashboard breakdown row) alongside `WeeklyProtectionBarChart`.
- [x] **Multi-Language Accessibility Lexicon**: Expanded `NsfwContentDetector` keyword lexicon with Unicode word boundaries across Hindi/Hinglish, Devanagari, Arabic, Indonesian/Malay, Turkish, Russian, and Italian, plus Option A accounting `XXX` exclusion.
- [x] **Encrypted DoH Upstream**: Added RFC 8484 DNS-over-HTTPS upstream resolution (`DohUpstreamClient`) with pinned family-safe bootstrap IPs and UDP 53 fallback.
