# ZevBlock System Architecture 🏛️

This document describes the architectural layout, core design patterns, component interactions, and data flows of **ZevBlock**.

---

## 🏗️ High-Level Architectural Diagram

```
                             +-----------------------------+
                             |       User / System         |
                             +-----------------------------+
                                       |            |
                    Network Queries    |            | Screen Node Events
                           v                        v
            +---------------------------+   +-------------------------------+
            |    DnsBlockerVpnService   |   |   ShieldAccessibilityService  |
            |     (Virtual Split VPN)   |   |   (Address Bar & Node Scraper)|
            +---------------------------+   +-------------------------------+
                      |            |                       |           |
              Allowed |            | Blocked / SafeSearch  | Match     | Settings
                      v            v                       v           v
           +----------------+ +---------------+     +---------+ +--------------------+
           | Cloudflare 1.1 | | VIP Rewrite / |     | Overlay | | SettingsTamperGuard|
           | CleanBrowsing  | | Sinkhole 0.0  |     | Warning | | (Intercept Back)   |
           +----------------+ +---------------+     +---------+ +--------------------+
                                       ^                        ^
                                       |                        |
            +---------------------------------------------------------------+
            |            DeviceAdminManager & TamperLockManager             |
            |        (DPM Policies, Offline HMAC PIN, Partner Lock)         |
            +---------------------------------------------------------------+
                                       ^
                                       | Reads / Configures
            +---------------------------------------------------------------+
            |                     Jetpack Compose UI                        |
            |       (Dashboard, Onboarding, Rules, Diagnostics)            |
            +---------------------------------------------------------------+
```

---

## 🛡️ Core Defensive Layers

### 1. Network Layer: Virtual Split DNS Sinkhole
- **Key Service**: `com.zevbuild.zevblock.vpn.DnsBlockerVpnService`
- **Mechanism**:
  - Sets up an Android `VpnService` with virtual IP `10.254.1.1/32` (and `fd00::1/128`).
  - Routes **only port 53** traffic through the TUN interface. All standard TCP/UDP payload traffic flows direct via cellular/Wi-Fi interfaces without overhead.
- **Sub-components**:
  - `DnsPacketParser`: Parses raw UDP datagrams into structured DNS queries (domain name, record type).
  - `DomainBlocklistMatcher`: Evaluates requested domains using hierarchical label suffix matching against immutable adult seeds, synced open-source adult feeds (`HaGeZi NSFW`, `StevenBlack Porn`, `OISD NSFW`), and custom user rules.
  - `OpenSourceFilterManager` & `FilterSyncJobService`: Fetches, caches atomically (`filesDir/filter_feeds/`), and hot-swaps curated open-source adult lists every 24h over Wi-Fi (`JobScheduler`), enforced non-bypassably in Tier 1.
  - `SafeSearchManager`: Intercepts queries to Google, YouTube, Bing, Yahoo, DuckDuckGo, Brave, and Qwant, returning hardcoded SafeSearch VIP A/AAAA records.
  - `DnsPacketBuilder`: Constructs standard DNS response packets (`A 0.0.0.0` or VIP answers) directly in-memory.
  - **Upstream Forwarding (`DohUpstreamClient`)**: Allowed queries are forwarded over encrypted RFC 8484 DNS-over-HTTPS (`family.cloudflare-dns.com` / `doh.cleanbrowsing.org` with pinned bootstrap IPs) with automatic UDP port 53 fallback.

### 2. Screen & App Inspection Layer: Accessibility Shield
- **Key Service**: `com.zevbuild.zevblock.accessibility.ShieldAccessibilityService`
- **Mechanism**:
  - Intercepts `AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED` and `TYPE_WINDOW_STATE_CHANGED`.
  - Maintains strict node traversal depth limits and debounce timers to avoid UI stutter or battery consumption.
- **Sub-components**:
  - `BrowserUrlExtractor`: Recognizes address bar view IDs across 30+ popular Android browsers (Chrome, Firefox, Brave, Samsung Internet, Opera, Kiwi, etc.) and extracts the current URL.
  - `NsfwContentDetector` & `TrustedAppExemptions`: Performs Unicode word-boundary regex matching on extracted URLs, search parameters (`?q=`, `&search_query=`), and raw on-screen text across 12+ languages, with Option A accounting/masked `XXX` exclusions and fixed `TrustedAppExemptions` for accounting/finance apps.
  - `SettingsTamperGuard`: Detects navigation within `com.android.settings`. If user attempts to enter App Info, force-stop ZevBlock, or disable Accessibility/Device Admin privileges, it immediately dispatches `GLOBAL_ACTION_BACK` or navigates home.

### 3. Device Governance & Anti-Tamper Layer
- **Key Classes**:
  - `com.zevbuild.zevblock.core.admin.DeviceAdminManager`
  - `com.zevbuild.zevblock.receiver.ShieldDeviceAdminReceiver`
  - `com.zevbuild.zevblock.core.security.TamperLockManager`
- **Mechanism**:
  - Integrates with Android `DevicePolicyManager`.
  - Supports Device Owner policies:
    - `DISALLOW_CONFIG_PRIVATE_DNS`: Prevents user from setting DoT (Private DNS) to bypass the local VPN sinkhole.
    - `DISALLOW_SAFE_BOOT`: Prevents booting into safe mode to disable security services.
    - `DISALLOW_INSTALL_UNKNOWN_SOURCES`: Blocks sideloading APKs.
    - Always-On VPN lockdown.
  - `TamperLockManager`: Implements offline partner accountability using HMAC-SHA256 tokens and QR codes. Disabling features requires a cryptographic partner signature or an enforced delay timer.

### 4. Presentation Layer: Jetpack Compose UI
- **Activity**: `com.zevbuild.zevblock.MainActivity`
- **UI Architecture**: Single Activity, declarative Jetpack Compose UI with `ZevBlockTheme` (Slate Dark default & Calm Light support) and a 4-tab Material 3 navigation architecture (`Shield`, `Rules`, `Partner`, `Settings`) with `ON_RESUME` permission auto-sync.
- **Key Screens & Modals**:
  - `DashboardScreen` ("Shield"): Honest independent status for VPN, Accessibility, Device Hardening (Standard vs Admin vs Device Owner), interactive 7-day momentum breakdown, and recovery banner when services are interrupted.
  - `CustomRulesScreen` ("Rules"): `LazyColumn` management of custom domains & keywords, live 24h cooldown countdowns, and a read-only `Baseline & Lookup` explorer (`Why was X blocked?`).
  - `PartnerSetupScreen` ("Partner"): Spec-compliant ISO/IEC 18004 QR & authenticator deep-link pairing wizard, Vault-locked secret storage once verified, segmented 6-digit OTP input, live brute-force lockout feedback, temporary bypass window, and monotonic hardware cooldown unlocks.
  - `SettingsScreen` & `GuidedSetupSheet`: Guard toggle controls (Partner-gated when reducing protection), notification display style, privacy/limits disclosures, OTA updates, guided setup wizard (Android 13+ Restricted Settings, Battery Keep-Alive, Notifications, ADB/Shizuku Device Owner), and collapsible Developer & QA Lab.
  - `LiveDnsTelemetryModal` / `NetworkTelemetryWaveCard`: On-demand RAM-only stream with pause/clear privacy controls and real upstream latency metrics.
  - `OverlayManager` / `SecurityWarningOverlayActivity`: Calm recovery-focused intervention overlay displaying rule category badges and streak encouragement.

### 5. Diagnostics & Lifecycle
- `AppLogger` & `LogStore`: Privacy-safe rotating JSONL diagnostic logger (`filesDir/logs/zevblock.log` + `.1`, 512 KB / 2,000 entries) with 400-entry RAM `StateFlow` ring buffer, URL/secret redaction, `FileProvider` export, and in-app `LogViewerScreen` accessible from Settings.
- `BootCompletedReceiver`: Automatically reboots VPN when user-unlocked and VPN was expected active.
- `CrashGuardManager`: Global uncaught exception safeguard & coroutine exception handler backed by `AppLogger` and `LogStore`.
- `AppUpdateManager`: Checks GitHub Releases API on foreground resume (30-min cooldown), auto-downloads verified APKs, checks SHA-256 & signing certificates, and supports Device Owner `PackageInstaller.Session` self-updates.
