package com.zevbuild.zevblock.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import com.zevbuild.zevblock.MainActivity
import com.zevbuild.zevblock.R
import com.zevbuild.zevblock.core.accessibility.NsfwContentDetector
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.CrashGuardManager
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.core.dns.DnsLogEntry
import com.zevbuild.zevblock.core.dns.DnsPacketBuilder
import com.zevbuild.zevblock.core.dns.DnsPacketParser
import com.zevbuild.zevblock.core.dns.DnsQuestion
import com.zevbuild.zevblock.core.dns.DnsRecordType
import com.zevbuild.zevblock.core.dns.DohUpstreamClient
import com.zevbuild.zevblock.core.dns.DomainBlocklistMatcher
import com.zevbuild.zevblock.core.dns.FilterSyncJobService
import com.zevbuild.zevblock.core.dns.IpUdpPacket
import com.zevbuild.zevblock.core.dns.OpenSourceFilterManager
import com.zevbuild.zevblock.core.dns.ParsedDnsQuery
import com.zevbuild.zevblock.core.dns.SafeSearchManager
import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import com.zevbuild.zevblock.core.rules.CustomShieldRuleManager
import com.zevbuild.zevblock.core.security.TamperLockManager
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.coroutineContext

/**
 * DnsBlockerVpnService:
 * High-performance, battery-efficient local DNS sinkhole VpnService.
 * Intercepts DNS queries on virtual address 10.254.1.1 / fd00::1:
 * - Enforces SafeSearch VIP rewriting (e.g. www.google.com -> 216.239.38.120).
 * - Matches domains against in-memory StevenBlack hosts blocklists.
 * - Forwards clean queries to upstream resolvers (1.1.1.3 / 185.228.168.10) using protected sockets.
 * - Tracks live Download/Upload speeds & daily data usage in the system Notification Panel.
 */
open class DnsBlockerVpnService : VpnService() {

    private val vpnLifecycleLock = Any()
    private var vpnInterface: ParcelFileDescriptor? = null
    private var vpnSessionJob: CompletableJob? = null
    private var serviceJob: Job? = null
    private var telemetryJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var customRuleManager: CustomShieldRuleManager? = null
    @Volatile
    private var isIpv6ActiveOnNetwork: Boolean = false
    @Volatile
    private var channelCreated: Boolean = false
    @Volatile
    private var lastServFailLogElapsed: Long = 0L
    private val upstreamQueryIdGen = AtomicInteger(1000)
    private val scope = CoroutineScope(
        SupervisorJob() + Dispatchers.IO + CrashGuardManager.coroutineExceptionHandler("DnsBlockerVpnService")
    )
    private val upstreamSemaphore = Semaphore(32)

    override fun onCreate() {
        super.onCreate()
        CrashGuardManager.initContext(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        Log.i(TAG, "DnsBlockerVpnService received action: $action")

        return when (action) {
            ACTION_STOP -> {
                ensureForegroundForStopContract()
                stopVpn()
                START_NOT_STICKY
            }
            else -> {
                val started = startVpn()
                if (started) START_STICKY else START_NOT_STICKY
            }
        }
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by system or superseded by another VPN.")
        AppLogger.w(LogCategory.VPN, TAG, "VPN permission revoked by OS or superseded by another VPN")
        CrashGuardManager.recordServiceRecovery("DnsBlockerVpnService", "VPN revoked by OS or another VPN service")
        stopVpn()
    }

    private fun ensureForegroundForStopContract() {
        if (_isRunning.value) return
        try {
            ensureNotificationChannel()
            val stopNotification = buildNotification(
                titleText = "ZevBlock DNS Shield",
                statusText = "Stopping DNS Sinkhole..."
            )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    stopNotification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForeground(NOTIFICATION_ID, stopNotification)
            }
        } catch (t: Throwable) {
            Log.w(TAG, "Could not promote service before stop: ${t.message}")
        }
    }

    private fun ensureDependencies() {
        CrashGuardManager.initContext(applicationContext)
        ZevBlockPreferences.applyFromStorage(applicationContext)
        val tamperLock = TamperLockManager(applicationContext)
        if (statsManager == null) {
            statsManager = com.zevbuild.zevblock.core.stats.ProtectionStatsManager(
                applicationContext,
                tamperLock
            )
        }
        if (customRuleManager == null) {
            customRuleManager = CustomShieldRuleManager(
                applicationContext,
                tamperLock,
                blocklistMatcher,
                NsfwContentDetector.shared
            )
        } else {
            customRuleManager?.loadPersistedRules()
        }
        OpenSourceFilterManager.init(applicationContext)
        OpenSourceFilterManager.loadCachedFeedsIntoMatcher(applicationContext, blocklistMatcher)
        FilterSyncJobService.schedulePeriodicSync(applicationContext)
    }

    private fun startVpn(): Boolean {
        // Always satisfy the Android O+ startForegroundService() 5-second contract first,
        // even if the service is already running, to prevent ForegroundServiceDidNotStartInTimeException.
        try {
            ensureNotificationChannel()
            val initialNotification = buildNotification(
                titleText = "ZevBlock • ↓ ${formatSpeed(_downloadSpeedBps.value)}  ↑ ${formatSpeed(_uploadSpeedBps.value)}",
                statusText = if (_isRunning.value) "DNS Sinkhole & Speed Monitor Active" else "Starting DNS Sinkhole & Speed Monitor...",
                bigText = "Local DNS sinkhole (10.254.1.1) and real-time network speed telemetry active."
            )

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    initialNotification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIFICATION_ID, initialNotification)
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Failed to promote DnsBlockerVpnService to foreground", t)
            AppLogger.e(LogCategory.VPN, TAG, "Failed to promote VPN service to foreground", t)
            CrashGuardManager.recordHandledException("DnsBlockerVpnService.startForeground", t, autoRecovered = true)
            stopSelf()
            return false
        }

        ensureDependencies()

        if (_isRunning.value && vpnInterface != null) {
            Log.i(TAG, "VPN is already running; foreground state refreshed.")
            return true
        }

        try {
            if (prepare(this) != null) {
                Log.w(TAG, "VPN consent not granted yet; stopping foreground service cleanly.")
                AppLogger.w(LogCategory.VPN, TAG, "Stopped unpermitted VPN start (consent not granted)")
                CrashGuardManager.recordServiceRecovery("DnsBlockerVpnService", "Stopped unpermitted background VPN start safely.")
                stopVpn()
                return false
            }

            val hasIpv6 = detectActiveIpv6Connectivity(applicationContext)
            isIpv6ActiveOnNetwork = hasIpv6

            val builder = Builder()
                .setSession("ZevBlock DNS Sinkhole")
                .setMtu(TUN_MTU)
                .setBlocking(true)
                // Virtual client endpoint (Decoupled from DNS Server IP to prevent Linux loopback capture!)
                .addAddress("10.254.1.2", 32)
                // Assign local sinkhole virtual gateway as system DNS server
                .addDnsServer("10.254.1.1")
                // Route only virtual DNS traffic through TUN to preserve native TCP/UDP speed!
                .addRoute("10.254.1.1", 32)
                // Intercept common hardcoded IPv4 public DNS servers to prevent app bypasses
                .addRoute("8.8.8.8", 32)
                .addRoute("8.8.4.4", 32)
                .addRoute("1.1.1.1", 32)
                .addRoute("1.0.0.1", 32)
                .addRoute("9.9.9.9", 32)
                .addRoute("94.140.14.14", 32)

            if (hasIpv6) {
                builder
                    .addAddress("fd00::2", 128)
                    .addDnsServer("fd00::1")
                    .addRoute("fd00::1", 128)
                    // Intercept common hardcoded IPv6 public DNS servers
                    .addRoute("2001:4860:4860::8888", 128)
                    .addRoute("2001:4860:4860::8844", 128)
                    .addRoute("2606:4700:4700::1111", 128)
                    .addRoute("2606:4700:4700::1001", 128)
                    .addRoute("2620:fe::fe", 128)
                    .addRoute("2620:fe::9", 128)
                    .addRoute("2a10:50c0::ad1:ff", 128)
                    .addRoute("2a10:50c0::ad2:ff", 128)
            }

            // Exclude self application from VPN routing to avoid socket loopback deadlocks
            try {
                builder.addDisallowedApplication(packageName)
            } catch (e: Exception) {
                Log.w(TAG, "Could not disallow self package from VPN: ${e.message}")
            }

            try {
                builder.setUnderlyingNetworks(null)
            } catch (e: Exception) {
                Log.w(TAG, "Could not set underlying networks: ${e.message}")
            }

            val established = builder.establish()
            if (established == null) {
                Log.e(TAG, "Failed to establish VPN TUN interface.")
                AppLogger.e(LogCategory.VPN, TAG, "Failed to establish VPN TUN interface")
                stopVpn()
                return false
            }

            val sessionJob: CompletableJob
            synchronized(vpnLifecycleLock) {
                vpnSessionJob?.cancel()
                sessionJob = SupervisorJob(scope.coroutineContext[Job])
                vpnSessionJob = sessionJob
                vpnInterface = established
                _isRunning.value = true

                serviceJob = scope.launch(sessionJob) {
                    runPacketLoop(established, sessionJob)
                }
                telemetryJob = scope.launch(sessionJob) {
                    runTrafficAndNotificationLoop()
                }
            }

            registerUnderlyingNetworkCallback()

            scope.launch(sessionJob) {
                OpenSourceFilterManager.syncIfDue(applicationContext, blocklistMatcher)
            }

            val customDomainCount = blocklistMatcher.getCustomBlockedDomains().size
            val syncedAdultCount = blocklistMatcher.getSyncedAdultRuleCount()
            Log.i(TAG, "ZevBlock DNS Sinkhole established (ipv6=$hasIpv6, customDomains=$customDomainCount, syncedAdult=$syncedAdultCount).")
            AppLogger.i(LogCategory.VPN, TAG, "VPN established (ipv6=$hasIpv6, customDomains=$customDomainCount, syncedAdult=$syncedAdultCount)")
            return true
        } catch (t: Throwable) {
            Log.e(TAG, "Fatal error establishing VPN", t)
            AppLogger.e(LogCategory.VPN, TAG, "Fatal error establishing VPN", t)
            CrashGuardManager.recordHandledException("DnsBlockerVpnService.establish", t, autoRecovered = true)
            stopVpn()
            return false
        }
    }

    private fun registerUnderlyingNetworkCallback() {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            unregisterUnderlyingNetworkCallback()
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    isIpv6ActiveOnNetwork = detectActiveIpv6Connectivity(applicationContext)
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) {
                    isIpv6ActiveOnNetwork = detectActiveIpv6Connectivity(applicationContext)
                }

                override fun onLost(network: Network) {
                    isIpv6ActiveOnNetwork = detectActiveIpv6Connectivity(applicationContext)
                }
            }
            cm.registerNetworkCallback(request, cb)
            networkCallback = cb
        } catch (e: Exception) {
            Log.w(TAG, "Could not register underlying network callback: ${e.message}")
        }
    }

    private fun unregisterUnderlyingNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun detectActiveIpv6Connectivity(context: Context): Boolean {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return false
            for (network in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
                val lp = cm.getLinkProperties(network) ?: continue
                val hasGlobalIpv6 = lp.linkAddresses.any { la ->
                    val addr = la.address
                    addr is Inet6Address && !addr.isLinkLocalAddress && !addr.isLoopbackAddress && !addr.isMulticastAddress
                }
                val hasIpv6DefaultRoute = lp.routes.any { route ->
                    route.isDefaultRoute && (route.destination.address is Inet6Address || route.gateway is Inet6Address)
                }
                if (hasGlobalIpv6 || hasIpv6DefaultRoute) {
                    return true
                }
            }
            false
        } catch (e: Exception) {
            Log.w(TAG, "IPv6 probe failed; assuming IPv4-only: ${e.message}")
            false
        }
    }

    /**
     * Samples device and app-level TrafficStats every 2 seconds to compute live
     * download/upload speeds and daily data usage, updating both UI StateFlows
     * and the persistent Notification Panel without unnecessary binder/disk churn.
     */
    private suspend fun runTrafficAndNotificationLoop() {
        val myUid = Process.myUid()
        val trafficPrefs = applicationContext.getSharedPreferences(TRAFFIC_PREFS_NAME, Context.MODE_PRIVATE)
        val powerManager = applicationContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val dayFormatter = SimpleDateFormat("yyyy-MM-dd", Locale.US)

        var lastRx = TrafficStats.getTotalRxBytes().let { if (it >= 0L) it else -1L }
        var lastTx = TrafficStats.getTotalTxBytes().let { if (it >= 0L) it else -1L }
        var lastAppRx = TrafficStats.getUidRxBytes(myUid).let { if (it >= 0L) it else -1L }
        var lastAppTx = TrafficStats.getUidTxBytes(myUid).let { if (it >= 0L) it else -1L }
        var lastSampleElapsed = SystemClock.elapsedRealtime()
        var lastPrefsWriteElapsed = lastSampleElapsed
        var lastDnsSnapshotElapsed = lastSampleElapsed
        var lastDnsSnapshotTotal = _totalQueries.get()
        var lastNotifKey: Triple<String, String, String>? = null

        var savedDay = dayFormatter.format(System.currentTimeMillis())
        val storedDay = trafficPrefs.getString("current_day", "")
        var dayDl = if (storedDay == savedDay) trafficPrefs.getLong("day_dl_bytes", 0L) else 0L
        var dayUl = if (storedDay == savedDay) trafficPrefs.getLong("day_ul_bytes", 0L) else 0L
        var dayAppDl = if (storedDay == savedDay) trafficPrefs.getLong("day_app_dl_bytes", 0L) else 0L
        var dayAppUl = if (storedDay == savedDay) trafficPrefs.getLong("day_app_ul_bytes", 0L) else 0L
        var dirtyTrafficPrefs = storedDay != savedDay

        _todayDownloadBytes.value = dayDl
        _todayUploadBytes.value = dayUl
        _todayAppDownloadBytes.value = dayAppDl
        _todayAppUploadBytes.value = dayAppUl

        try {
            while (coroutineContext.isActive && _isRunning.value) {
                delay(2000L)
                if (!coroutineContext.isActive || !_isRunning.value) break

                val nowElapsed = SystemClock.elapsedRealtime()
                val elapsedSec = ((nowElapsed - lastSampleElapsed) / 1000.0).coerceAtLeast(0.5)
                lastSampleElapsed = nowElapsed

                val (deltaRx, nextRx) = computeTrafficDelta(TrafficStats.getTotalRxBytes(), lastRx)
                val (deltaTx, nextTx) = computeTrafficDelta(TrafficStats.getTotalTxBytes(), lastTx)
                val (deltaAppRx, nextAppRx) = computeTrafficDelta(TrafficStats.getUidRxBytes(myUid), lastAppRx)
                val (deltaAppTx, nextAppTx) = computeTrafficDelta(TrafficStats.getUidTxBytes(myUid), lastAppTx)

                lastRx = nextRx
                lastTx = nextTx
                lastAppRx = nextAppRx
                lastAppTx = nextAppTx

                val dlSpeed = (deltaRx / elapsedSec).toLong()
                val ulSpeed = (deltaTx / elapsedSec).toLong()
                val appDlSpeed = (deltaAppRx / elapsedSec).toLong()
                val appUlSpeed = (deltaAppTx / elapsedSec).toLong()

                _downloadSpeedBps.value = dlSpeed
                _uploadSpeedBps.value = ulSpeed
                _appDownloadSpeedBps.value = appDlSpeed
                _appUploadSpeedBps.value = appUlSpeed

                val todayKey = dayFormatter.format(System.currentTimeMillis())
                val dayChanged = todayKey != savedDay
                if (dayChanged) {
                    savedDay = todayKey
                    dayDl = 0L
                    dayUl = 0L
                    dayAppDl = 0L
                    dayAppUl = 0L
                    dirtyTrafficPrefs = true
                }

                val hasTrafficDelta = deltaRx > 0L || deltaTx > 0L || deltaAppRx > 0L || deltaAppTx > 0L
                if (hasTrafficDelta) {
                    dayDl += deltaRx
                    dayUl += deltaTx
                    dayAppDl += deltaAppRx
                    dayAppUl += deltaAppTx
                    dirtyTrafficPrefs = true
                }

                _todayDownloadBytes.value = dayDl
                _todayUploadBytes.value = dayUl
                _todayAppDownloadBytes.value = dayAppDl
                _todayAppUploadBytes.value = dayAppUl

                if (dirtyTrafficPrefs && (dayChanged || nowElapsed - lastPrefsWriteElapsed >= TRAFFIC_PERSIST_INTERVAL_MS)) {
                    trafficPrefs.edit()
                        .putString("current_day", savedDay)
                        .putLong("day_dl_bytes", dayDl)
                        .putLong("day_ul_bytes", dayUl)
                        .putLong("day_app_dl_bytes", dayAppDl)
                        .putLong("day_app_ul_bytes", dayAppUl)
                        .apply()
                    lastPrefsWriteElapsed = nowElapsed
                    dirtyTrafficPrefs = false
                }

                val blocked = _blockedQueries.get()
                val safe = _safeSearchQueries.get()
                val allowed = _allowedQueries.get()
                val total = _totalQueries.get()
                val latency = _lastUpstreamLatencyMs.value

                if (total > lastDnsSnapshotTotal && nowElapsed - lastDnsSnapshotElapsed >= 60_000L) {
                    lastDnsSnapshotElapsed = nowElapsed
                    lastDnsSnapshotTotal = total
                    AppLogger.d(
                        LogCategory.DNS,
                        TAG,
                        "DNS stats snapshot: total=$total, blocked=$blocked, safeSearch=$safe, allowed=$allowed, latencyMs=$latency"
                    )
                }

                val isInteractive = powerManager?.isInteractive ?: true
                if (!isInteractive || !_isRunning.value) continue

                val latencyLabel = if (latency > 0L) "${latency}ms" else "Ready"
                val notifMode = ZevBlockPreferences.getNotificationMode(applicationContext)

                val title: String
                val compactLine: String
                if (notifMode == ZevBlockPreferences.NOTIF_SPEED) {
                    title = "ZevBlock • ↓ ${formatSpeed(dlSpeed)}  ↑ ${formatSpeed(ulSpeed)}"
                    compactLine = "Today: ↓ ${formatBytes(dayDl)} ↑ ${formatBytes(dayUl)} • Session blocked: $blocked"
                } else {
                    val safeStatus = if (safeSearchManager.isEnabled) "SafeSearch On" else "SafeSearch Off"
                    title = "ZevBlock Active • $safeStatus"
                    compactLine = "Session blocked: $blocked • ${_activeUpstreamLabel.value} ($latencyLabel)"
                }
                val expandedText = buildString {
                    append("Live Speed: ↓ ${formatSpeed(dlSpeed)}  |  ↑ ${formatSpeed(ulSpeed)}\n")
                    append("Today's Data: ↓ ${formatBytes(dayDl)}  |  ↑ ${formatBytes(dayUl)} (App DNS: ↓ ${formatBytes(dayAppDl)} ↑ ${formatBytes(dayAppUl)})\n")
                    append("DNS Shield: $blocked Blocked • $safe SafeSearch • $allowed Allowed ($latencyLabel)")
                }

                val notifKey = Triple(title, compactLine, expandedText)
                if (notifKey != lastNotifKey && _isRunning.value) {
                    lastNotifKey = notifKey
                    updateNotification(titleText = title, statusText = compactLine, bigText = expandedText)
                }
            }
        } finally {
            if (dirtyTrafficPrefs) {
                try {
                    trafficPrefs.edit()
                        .putString("current_day", savedDay)
                        .putLong("day_dl_bytes", dayDl)
                        .putLong("day_ul_bytes", dayUl)
                        .putLong("day_app_dl_bytes", dayAppDl)
                        .putLong("day_app_ul_bytes", dayAppUl)
                        .apply()
                } catch (_: Exception) {
                }
            }
        }
    }

    private suspend fun runPacketLoop(pfd: ParcelFileDescriptor, sessionJob: CompletableJob) {
        val fis = FileInputStream(pfd.fileDescriptor)
        val fos = FileOutputStream(pfd.fileDescriptor)
        val packetBuffer = ByteArray(32767)

        Log.i(TAG, "Entering DNS TUN packet loop...")

        try {
            while (coroutineContext.isActive && _isRunning.value) {
                val bytesRead = try {
                    fis.read(packetBuffer)
                } catch (ioe: IOException) {
                    Log.i(TAG, "TUN read ended (${ioe.message}); exiting packet loop.")
                    break
                }
                if (bytesRead < 0) {
                    Log.i(TAG, "TUN EOF reached ($bytesRead); exiting packet loop.")
                    break
                }
                if (bytesRead == 0) continue

                try {
                    // 1. Parse raw IP/UDP packet
                    val ipPacket = DnsPacketParser.parseIpPacket(packetBuffer, bytesRead) ?: continue

                    // Filter for destination port 53 (DNS)
                    if (ipPacket.dstPort != 53) continue

                    // 2. Parse DNS Query message
                    val dnsQuery = DnsPacketParser.parseDnsQuery(ipPacket.payload) ?: continue
                    val domain = dnsQuery.question.name

                    val total = _totalQueries.incrementAndGet()
                    totalQueriesCount.value = total

                    val isBypassActive = TamperLockManager.isBypassActive(this@DnsBlockerVpnService)

                    // 3. Step A: SafeSearch VIP Check (Strictly enforced at all times to prevent adult search results)
                    val cnameTarget = safeSearchManager.getCnameTargetForDomain(domain)
                    val qType = dnsQuery.question.qType
                    val needsDynamicSafeSearchResolution = cnameTarget != null &&
                        (qType == DnsRecordType.A || qType == DnsRecordType.AAAA) &&
                        safeSearchManager.getCachedVip(cnameTarget, qType) == null &&
                        !(cnameTarget == SafeSearchManager.DUCKDUCKGO_SAFE_CNAME && qType == DnsRecordType.A)

                    if (needsDynamicSafeSearchResolution && cnameTarget != null) {
                        scope.launch(sessionJob) {
                            upstreamSemaphore.withPermit {
                                resolveCnameSafeSearchAndReply(ipPacket, dnsQuery, cnameTarget, fos)
                            }
                        }
                        continue
                    }

                    val safeSearchResponse = safeSearchManager.rewriteDns(dnsQuery)
                    if (safeSearchResponse != null) {
                        val outPackets = DnsPacketBuilder.wrapDnsResponsePacketsInUdpIp(ipPacket, safeSearchResponse, TUN_MTU)
                        writePacketsToTun(fos, outPackets)
                        val safeCount = _safeSearchQueries.incrementAndGet()
                        safeSearchQueriesCount.value = safeCount
                        val vipDescription = safeSearchManager.describeMatch(domain) ?: "SafeSearch VIP"
                        logDnsEvent(
                            domain = domain,
                            type = "SafeSearch VIP",
                            isBlocked = false,
                            isSafeSearch = true,
                            reason = "Tier 1: Forced Strict SafeSearch -> $vipDescription"
                        )
                        statsManager?.recordDnsQuery(isBlocked = false, isSafeSearch = true)
                        continue
                    }

                    // 4. Step B: Domain Blocklist Check
                    // Zero-Bypass Guarantee: Built-in adult domains are IMMUTABLE and ALWAYS sinkholed, even during temporary bypass!
                    val blockResult = blocklistMatcher.isBlocked(domain)
                    val shouldBlock = if (isBypassActive) {
                        blocklistMatcher.isHardcodedAdultDomain(domain)
                    } else {
                        blockResult.isBlocked
                    }

                    if (shouldBlock) {
                        val sinkholeResponse = DnsPacketBuilder.buildSinkholeResponse(dnsQuery, blockedIp = "0.0.0.0", isNxDomain = false)
                        val outPackets = DnsPacketBuilder.wrapDnsResponsePacketsInUdpIp(ipPacket, sinkholeResponse, TUN_MTU)
                        writePacketsToTun(fos, outPackets)
                        val blockedCount = _blockedQueries.incrementAndGet()
                        blockedQueriesCount.value = blockedCount
                        val blockReason = if (isBypassActive) "Adult Shield Blocklist" else blockResult.reason
                        logDnsEvent(
                            domain = domain,
                            type = "Blocked (0.0.0.0)",
                            isBlocked = true,
                            isSafeSearch = false,
                            reason = "Tier 2 Sinkhole: $blockReason -> 0.0.0.0"
                        )
                        statsManager?.recordDnsQuery(isBlocked = true, isSafeSearch = false)
                        continue
                    }

                    // 5. Step C: Forward clean query to Upstream Adult-Filtering DNS Resolver asynchronously
                    scope.launch(sessionJob) {
                        upstreamSemaphore.withPermit {
                            forwardUpstreamDns(ipPacket, dnsQuery, fos)
                        }
                    }
                } catch (ioe: IOException) {
                    if (!coroutineContext.isActive || !_isRunning.value || !pfd.fileDescriptor.valid()) {
                        Log.i(TAG, "TUN closed during packet write (${ioe.message}); exiting packet loop.")
                        break
                    }
                    Log.w(TAG, "Transient TUN write IOException: ${ioe.message}")
                } catch (e: Exception) {
                    if (!coroutineContext.isActive || !_isRunning.value) {
                        break
                    }
                    Log.e(TAG, "Error processing DNS packet in loop", e)
                    delay(50)
                }
            }
        } finally {
            try { fis.close() } catch (_: Exception) {}
            try { fos.close() } catch (_: Exception) {}
            if (_isRunning.value) {
                Log.w(TAG, "Packet loop terminated while VPN still marked active; invoking stopVpn().")
                AppLogger.w(LogCategory.VPN, TAG, "Packet loop exited while active; stopping VPN cleanly")
                stopVpn()
            }
        }
    }

    private fun buildUpstreamServerList(preferIpv6: Boolean): List<String> {
        val hasIpv6 = isIpv6ActiveOnNetwork || detectActiveIpv6Connectivity(applicationContext)
        return when {
            hasIpv6 && preferIpv6 -> listOf(
                UPSTREAM_DNS_CLOUDFLARE_IPV6_1,
                UPSTREAM_DNS_CLOUDFLARE_IPV4_1,
                UPSTREAM_DNS_CLEANBROWSING_IPV6,
                UPSTREAM_DNS_CLOUDFLARE_IPV6_2,
                UPSTREAM_DNS_ADGUARD_FAMILY_IPV6,
                UPSTREAM_DNS_CLOUDFLARE_IPV4_2,
                UPSTREAM_DNS_CLEANBROWSING_IPV4
            )
            hasIpv6 -> listOf(
                UPSTREAM_DNS_CLOUDFLARE_IPV4_1,
                UPSTREAM_DNS_CLOUDFLARE_IPV4_2,
                UPSTREAM_DNS_CLEANBROWSING_IPV4,
                UPSTREAM_DNS_ADGUARD_FAMILY_IPV4,
                UPSTREAM_DNS_CLOUDFLARE_IPV6_1,
                UPSTREAM_DNS_CLEANBROWSING_IPV6
            )
            else -> listOf(
                UPSTREAM_DNS_CLOUDFLARE_IPV4_1,
                UPSTREAM_DNS_CLOUDFLARE_IPV4_2,
                UPSTREAM_DNS_CLEANBROWSING_IPV4,
                UPSTREAM_DNS_ADGUARD_FAMILY_IPV4
            )
        }
    }

    private fun queryProtectedUpstream(
        queryBytes: ByteArray,
        expectedQuery: ParsedDnsQuery,
        upstreamServers: List<String>
    ): Pair<ByteArray, String>? {
        for (serverIp in upstreamServers) {
            if (!_isRunning.value) return null
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                protect(socket) // Critical: socket bypasses VPN interface!
                val upstreamAddr = InetAddress.getByName(serverIp)
                val startMs = SystemClock.elapsedRealtime()
                val deadlineMs = startMs + UPSTREAM_TIMEOUT_MS
                socket.soTimeout = UPSTREAM_TIMEOUT_MS

                val sendPacket = DatagramPacket(queryBytes, queryBytes.size, upstreamAddr, 53)
                socket.send(sendPacket)

                val recvBuffer = ByteArray(4096)
                while (_isRunning.value) {
                    val remainingMs = (deadlineMs - SystemClock.elapsedRealtime()).toInt()
                    if (remainingMs <= 0) break
                    socket.soTimeout = remainingMs

                    val recvPacket = DatagramPacket(recvBuffer, recvBuffer.size)
                    socket.receive(recvPacket)

                    if (recvPacket.address != upstreamAddr || recvPacket.port != 53) {
                        Log.w(TAG, "Discarded spoofed DNS reply from unexpected source: ${recvPacket.address}:${recvPacket.port}")
                        continue
                    }

                    val payload = ByteArray(recvPacket.length)
                    System.arraycopy(recvBuffer, 0, payload, 0, recvPacket.length)

                    if (!DnsPacketParser.validateDnsResponse(payload, expectedQuery)) {
                        Log.w(TAG, "Discarded malformed or mismatched DNS response from $serverIp")
                        continue
                    }

                    val rtt = (SystemClock.elapsedRealtime() - startMs).coerceAtLeast(1L)
                    _lastUpstreamLatencyMs.value = rtt
                    _activeUpstreamLabel.value = resolverLabelForIp(serverIp)
                    return payload to serverIp
                }
            } catch (_: Exception) {
                // Try next resolver in the pool
            } finally {
                try { socket?.close() } catch (_: Exception) {}
            }
        }
        return null
    }

    private fun resolveCnameSafeSearchAndReply(
        incomingIpPacket: IpUdpPacket,
        clientQuery: ParsedDnsQuery,
        cnameTarget: String,
        fos: FileOutputStream
    ) {
        try {
            if (!_isRunning.value) return
            val qType = clientQuery.question.qType
            val upstreamQueryId = (upstreamQueryIdGen.getAndIncrement() and 0xFFFF)
            val syntheticQuery = buildUpstreamDnsQuery(upstreamQueryId, cnameTarget, qType)
            val servers = buildUpstreamServerList(preferIpv6 = incomingIpPacket.isIpv6)
            val result = queryProtectedUpstream(syntheticQuery.rawQueryBytes, syntheticQuery, servers)

            var isServFail = false
            val responsePayload: ByteArray = if (result != null) {
                val (upstreamBytes, _) = result
                val extracted = DnsPacketParser.extractFirstAddressRecord(upstreamBytes, qType)
                if (extracted != null) {
                    if (qType == DnsRecordType.A) {
                        safeSearchManager.cacheResolvedVip(cnameTarget, ipv4 = extracted.ip, ttlSeconds = extracted.ttlSeconds)
                    } else if (qType == DnsRecordType.AAAA) {
                        safeSearchManager.cacheResolvedVip(cnameTarget, ipv6 = extracted.ip, ttlSeconds = extracted.ttlSeconds)
                    }
                    safeSearchManager.rewriteDns(clientQuery) ?: DnsPacketBuilder.buildNoDataResponse(clientQuery)
                } else if (qType == DnsRecordType.AAAA) {
                    DnsPacketBuilder.buildNoDataResponse(clientQuery)
                } else {
                    isServFail = true
                    DnsPacketBuilder.buildServFailResponse(clientQuery)
                }
            } else if (qType == DnsRecordType.AAAA) {
                // Never leak unfiltered AAAA if upstream lookup failed; force IPv4 SafeSearch path
                DnsPacketBuilder.buildNoDataResponse(clientQuery)
            } else {
                isServFail = true
                DnsPacketBuilder.buildServFailResponse(clientQuery)
            }

            if (!_isRunning.value) return
            val outPackets = DnsPacketBuilder.wrapDnsResponsePacketsInUdpIp(incomingIpPacket, responsePayload, TUN_MTU)
            writePacketsToTun(fos, outPackets)

            if (isServFail) {
                logDnsEvent(
                    domain = clientQuery.question.name,
                    type = "SERVFAIL",
                    isBlocked = false,
                    isSafeSearch = false,
                    reason = "Tier 1 Timeout: SafeSearch CNAME upstream lookup failed -> SERVFAIL"
                )
            } else {
                val safeCount = _safeSearchQueries.incrementAndGet()
                safeSearchQueriesCount.value = safeCount
                val vipDescription = safeSearchManager.describeMatch(clientQuery.question.name) ?: cnameTarget
                logDnsEvent(
                    domain = clientQuery.question.name,
                    type = "SafeSearch VIP",
                    isBlocked = false,
                    isSafeSearch = true,
                    reason = "Tier 1: Forced Strict SafeSearch -> $vipDescription"
                )
                statsManager?.recordDnsQuery(isBlocked = false, isSafeSearch = true)
            }
        } catch (e: Exception) {
            Log.w(TAG, "SafeSearch CNAME resolution error: ${e.message}")
        }
    }

    private fun buildUpstreamDnsQuery(id: Int, domain: String, qType: Int): ParsedDnsQuery {
        val out = ByteArrayOutputStream()
        out.write((id shr 8) and 0xFF)
        out.write(id and 0xFF)
        out.write(0x01); out.write(0x00) // Standard query, RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        val clean = domain.lowercase().trimEnd('.')
        for (label in clean.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qType shr 8) and 0xFF); out.write(qType and 0xFF)
        out.write(0x00); out.write(0x01) // QCLASS = IN
        val raw = out.toByteArray()
        return ParsedDnsQuery(
            id = id,
            isRecursionDesired = true,
            question = DnsQuestion(name = clean, qType = qType, qClass = 1),
            rawQueryBytes = raw,
            questionEndOffset = raw.size
        )
    }

    /**
     * Forwards a query to upstream Adult-Filtering DNS resolvers:
     * tries encrypted DoH first when [isDohEnabled] is true, and falls back cleanly
     * to protected UDP port 53 family-safe resolvers on failure/timeout.
     */
    private suspend fun forwardUpstreamDns(incomingIpPacket: IpUdpPacket, dnsQuery: ParsedDnsQuery, fos: FileOutputStream) {
        try {
            if (!_isRunning.value) return
            val upstreamServers = buildUpstreamServerList(preferIpv6 = incomingIpPacket.isIpv6)
            val resolution = resolveUpstreamDnsWithFallback(
                dnsQuery = dnsQuery,
                upstreamServers = upstreamServers,
                udpLookup = { servers -> queryProtectedUpstream(dnsQuery.rawQueryBytes, dnsQuery, servers) }
            )

            if (!_isRunning.value) return

            if (resolution != null) {
                val outPackets = DnsPacketBuilder.wrapDnsResponsePacketsInUdpIp(
                    incomingIpPacket,
                    resolution.responseBytes,
                    TUN_MTU
                )
                writePacketsToTun(fos, outPackets)

                val allowedCount = _allowedQueries.incrementAndGet()
                allowedQueriesCount.value = allowedCount
                logDnsEvent(
                    domain = dnsQuery.question.name,
                    type = "Allowed (${resolution.sourceTag})",
                    isBlocked = false,
                    isSafeSearch = false,
                    reason = "Tier 3 Allowed: Resolved via ${resolution.resolverLabel}"
                )
                statsManager?.recordDnsQuery(isBlocked = false, isSafeSearch = false)
            } else {
                val servFail = DnsPacketBuilder.buildServFailResponse(dnsQuery)
                val outPackets = DnsPacketBuilder.wrapDnsResponsePacketsInUdpIp(incomingIpPacket, servFail, TUN_MTU)
                writePacketsToTun(fos, outPackets)
                logDnsEvent(
                    domain = dnsQuery.question.name,
                    type = "SERVFAIL",
                    isBlocked = false,
                    isSafeSearch = false,
                    reason = "Tier 3 Timeout: All upstream family resolvers timed out -> SERVFAIL"
                )
                val nowElapsed = SystemClock.elapsedRealtime()
                if (nowElapsed - lastServFailLogElapsed >= 30_000L) {
                    lastServFailLogElapsed = nowElapsed
                    AppLogger.w(
                        LogCategory.DNS,
                        TAG,
                        "All ${upstreamServers.size} upstream resolvers failed/timed out; returned SERVFAIL"
                    )
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Upstream DNS resolution error: ${e.message}")
        }
    }

    private fun writePacketsToTun(fos: FileOutputStream, packets: List<ByteArray>) {
        synchronized(fos) {
            for (packet in packets) {
                fos.write(packet)
            }
        }
    }

    private fun logDnsEvent(domain: String, type: String, isBlocked: Boolean, isSafeSearch: Boolean, reason: String) {
        recordDnsDecision(domain, type, isBlocked, isSafeSearch, reason)
    }

    private fun stopVpn() {
        try {
            statsManager?.flushDnsCounters()
        } catch (e: Exception) {
            Log.w(TAG, "Error flushing DNS counters on stop", e)
        }

        val pfdToClose: ParcelFileDescriptor?
        synchronized(vpnLifecycleLock) {
            if (!_isRunning.value && vpnInterface == null && vpnSessionJob == null) {
                try {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } catch (_: Exception) {
                }
                try {
                    stopSelf()
                } catch (_: Exception) {
                }
                return
            }

            Log.i(TAG, "Stopping ShieldGuard DNS Sinkhole...")
            AppLogger.i(
                LogCategory.VPN,
                TAG,
                "Stopping VPN (total=${_totalQueries.get()}, blocked=${_blockedQueries.get()}, safeSearch=${_safeSearchQueries.get()}, allowed=${_allowedQueries.get()})"
            )
            _isRunning.value = false
            _downloadSpeedBps.value = 0L
            _uploadSpeedBps.value = 0L
            _appDownloadSpeedBps.value = 0L
            _appUploadSpeedBps.value = 0L

            telemetryJob?.cancel()
            telemetryJob = null
            serviceJob?.cancel()
            serviceJob = null
            vpnSessionJob?.cancel()
            vpnSessionJob = null

            pfdToClose = vpnInterface
            vpnInterface = null
        }

        unregisterUnderlyingNetworkCallback()

        try {
            pfdToClose?.close()
        } catch (e: Exception) {
            Log.e(TAG, "Error closing VPN interface", e)
        }

        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (e: Exception) {
            Log.w(TAG, "stopForeground exception ignored", e)
        }
        try {
            stopSelf()
        } catch (e: Exception) {
            Log.w(TAG, "stopSelf exception ignored", e)
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        stopVpn()
    }

    // =========================================================================
    // NOTIFICATIONS
    // =========================================================================

    private fun buildNotification(
        titleText: String,
        statusText: String,
        bigText: String? = null
    ): Notification {
        ensureNotificationChannel()

        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(titleText)
            .setContentText(statusText)
            .setSubText("DNS Sinkhole")
            .setSmallIcon(R.drawable.ic_stat_zevblock_shield)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)

        if (!bigText.isNullOrBlank()) {
            builder.setStyle(
                NotificationCompat.BigTextStyle()
                    .setBigContentTitle(titleText)
                    .bigText(bigText)
            )
        }

        return builder.build()
    }

    private fun updateNotification(titleText: String, statusText: String, bigText: String? = null) {
        try {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            nm.notify(NOTIFICATION_ID, buildNotification(titleText, statusText, bigText))
        } catch (e: Exception) {
            Log.w(TAG, "Notification update skipped: ${e.message}")
        }
    }

    private fun ensureNotificationChannel() {
        if (channelCreated) return
        createNotificationChannel()
        channelCreated = true
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ZevBlock Live Speed & DNS Shield",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows real-time download/upload speed, daily data usage, and DNS sinkhole telemetry"
                setShowBadge(false)
            }
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(channel)
        }
    }

    companion object {
        const val TAG = "DnsBlockerVpnService"
        const val ACTION_START = "com.zevbuild.zevblock.vpn.action.START"
        const val ACTION_STOP = "com.zevbuild.zevblock.vpn.action.STOP"

        private const val CHANNEL_ID = "shieldguard_vpn_channel"
        private const val TRAFFIC_PREFS_NAME = "zevblock_traffic_daily_prefs"
        private const val NOTIFICATION_ID = 2001
        private const val MAX_RECENT_LOGS = 50
        private const val TUN_MTU = 1500
        private const val UPSTREAM_TIMEOUT_MS = 1200
        private const val TRAFFIC_PERSIST_INTERVAL_MS = 10_000L

        internal fun computeTrafficDelta(rawSample: Long, previousSample: Long): Pair<Long, Long> {
            if (rawSample < 0L) {
                return 0L to previousSample
            }
            if (previousSample < 0L) {
                return 0L to rawSample
            }
            if (rawSample < previousSample) {
                return 0L to rawSample
            }
            return (rawSample - previousSample) to rawSample
        }

        // Upstream Adult-Filtering Resolvers (Dual-Stack IPv4 & IPv6)
        // Cloudflare Family 1.1.1.3 (Malware + Adult Content Block)
        const val UPSTREAM_DNS_CLOUDFLARE_IPV4_1 = "1.1.1.3"
        const val UPSTREAM_DNS_CLOUDFLARE_IPV4_2 = "1.0.0.3"
        const val UPSTREAM_DNS_CLOUDFLARE_IPV6_1 = "2606:4700:4700::1113"
        const val UPSTREAM_DNS_CLOUDFLARE_IPV6_2 = "2606:4700:4700::1003"

        // CleanBrowsing Adult Filter
        const val UPSTREAM_DNS_CLEANBROWSING_IPV4 = "185.228.168.10"
        const val UPSTREAM_DNS_CLEANBROWSING_IPV6 = "2a0d:5600:33:4::"

        // AdGuard Family Protection
        const val UPSTREAM_DNS_ADGUARD_FAMILY_IPV4 = "94.140.14.15"
        const val UPSTREAM_DNS_ADGUARD_FAMILY_IPV6 = "2a10:50c0::bad1:ff"

        // Backward compatibility aliases
        const val UPSTREAM_DNS_PRIMARY = UPSTREAM_DNS_CLOUDFLARE_IPV4_1
        const val UPSTREAM_DNS_SECONDARY = UPSTREAM_DNS_CLOUDFLARE_IPV4_2
        const val UPSTREAM_DNS_CLEANBROWSING = UPSTREAM_DNS_CLEANBROWSING_IPV4

        // Global Shared State for UI binding
        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _totalQueries = AtomicLong(0L)
        val totalQueriesCount = MutableStateFlow(0L)

        private val _blockedQueries = AtomicLong(0L)
        val blockedQueriesCount = MutableStateFlow(0L)

        private val _safeSearchQueries = AtomicLong(0L)
        val safeSearchQueriesCount = MutableStateFlow(0L)

        private val _allowedQueries = AtomicLong(0L)
        val allowedQueriesCount = MutableStateFlow(0L)

        private val _downloadSpeedBps = MutableStateFlow(0L)
        val downloadSpeedBps: StateFlow<Long> = _downloadSpeedBps.asStateFlow()

        private val _uploadSpeedBps = MutableStateFlow(0L)
        val uploadSpeedBps: StateFlow<Long> = _uploadSpeedBps.asStateFlow()

        private val _appDownloadSpeedBps = MutableStateFlow(0L)
        val appDownloadSpeedBps: StateFlow<Long> = _appDownloadSpeedBps.asStateFlow()

        private val _appUploadSpeedBps = MutableStateFlow(0L)
        val appUploadSpeedBps: StateFlow<Long> = _appUploadSpeedBps.asStateFlow()

        private val _todayDownloadBytes = MutableStateFlow(0L)
        val todayDownloadBytes: StateFlow<Long> = _todayDownloadBytes.asStateFlow()

        private val _todayUploadBytes = MutableStateFlow(0L)
        val todayUploadBytes: StateFlow<Long> = _todayUploadBytes.asStateFlow()

        private val _todayAppDownloadBytes = MutableStateFlow(0L)
        val todayAppDownloadBytes: StateFlow<Long> = _todayAppDownloadBytes.asStateFlow()

        private val _todayAppUploadBytes = MutableStateFlow(0L)
        val todayAppUploadBytes: StateFlow<Long> = _todayAppUploadBytes.asStateFlow()

        private val _lastUpstreamLatencyMs = MutableStateFlow(0L)
        val lastUpstreamLatencyMs: StateFlow<Long> = _lastUpstreamLatencyMs.asStateFlow()

        private val _activeUpstreamLabel = MutableStateFlow("Cloudflare Family (1.1.1.3)")
        val activeUpstreamLabel: StateFlow<String> = _activeUpstreamLabel.asStateFlow()

        private val _isSessionLogPaused = MutableStateFlow(false)
        val isSessionLogPaused: StateFlow<Boolean> = _isSessionLogPaused.asStateFlow()

        private val recentLogsLock = Any()
        private val _recentLogs = MutableStateFlow<List<DnsLogEntry>>(emptyList())
        val recentLogs: StateFlow<List<DnsLogEntry>> = _recentLogs.asStateFlow()

        val blocklistMatcher = DomainBlocklistMatcher()
        val safeSearchManager = SafeSearchManager()
        var statsManager: com.zevbuild.zevblock.core.stats.ProtectionStatsManager? = null

        @Volatile
        var isDohEnabled: Boolean = true

        @Volatile
        var dohProviderId: String = ZevBlockPreferences.DOH_PROVIDER_CLOUDFLARE_FAMILY

        internal data class UpstreamResolution(
            val responseBytes: ByteArray,
            val sourceTag: String,
            val resolverLabel: String
        )

        internal suspend fun resolveUpstreamDnsWithFallback(
            dnsQuery: ParsedDnsQuery,
            upstreamServers: List<String>,
            udpLookup: (List<String>) -> Pair<ByteArray, String>?
        ): UpstreamResolution? {
            if (isDohEnabled) {
                val provider = dohProviderId
                val dohResult = DohUpstreamClient.query(
                    queryWire = dnsQuery.rawQueryBytes,
                    expectedQuery = dnsQuery,
                    providerId = provider
                )
                if (dohResult != null) {
                    _lastUpstreamLatencyMs.value = dohResult.latencyMs
                    _activeUpstreamLabel.value = dohResult.providerLabel
                    return UpstreamResolution(
                        responseBytes = dohResult.responseBytes,
                        sourceTag = "DoH",
                        resolverLabel = dohResult.providerLabel
                    )
                }
                AppLogger.w(
                    LogCategory.DNS,
                    TAG,
                    "DoH upstream failed or timed out (provider=$provider); falling back to protected UDP 53"
                )
            }

            val udpResult = udpLookup(upstreamServers) ?: return null
            val (dnsAnswerPayload, resolvedIp) = udpResult
            return UpstreamResolution(
                responseBytes = dnsAnswerPayload,
                sourceTag = resolvedIp,
                resolverLabel = resolverLabelForIp(resolvedIp)
            )
        }

        private fun resolverLabelForIp(ip: String): String = when (ip) {
            UPSTREAM_DNS_CLOUDFLARE_IPV4_1, UPSTREAM_DNS_CLOUDFLARE_IPV4_2,
            UPSTREAM_DNS_CLOUDFLARE_IPV6_1, UPSTREAM_DNS_CLOUDFLARE_IPV6_2 -> "Cloudflare Family (1.1.1.3)"
            UPSTREAM_DNS_CLEANBROWSING_IPV4, UPSTREAM_DNS_CLEANBROWSING_IPV6 -> "CleanBrowsing Adult Filter"
            UPSTREAM_DNS_ADGUARD_FAMILY_IPV4, UPSTREAM_DNS_ADGUARD_FAMILY_IPV6 -> "AdGuard Family DNS"
            else -> ip
        }

        fun setSessionLogPaused(paused: Boolean) {
            _isSessionLogPaused.value = paused
        }

        fun clearSessionLogs() {
            synchronized(recentLogsLock) {
                _recentLogs.value = emptyList()
            }
        }

        /**
         * Records a DNS link evaluation decision into live RAM telemetry counters and logs.
         * Never persists URLs or queried domains to disk.
         */
        fun recordDnsDecision(
            domain: String,
            type: String,
            isBlocked: Boolean,
            isSafeSearch: Boolean,
            reason: String
        ) {
            if (_isSessionLogPaused.value) return
            val entry = DnsLogEntry(
                domain = domain,
                recordType = type,
                isBlocked = isBlocked,
                isSafeSearchRewritten = isSafeSearch,
                reason = reason
            )
            synchronized(recentLogsLock) {
                val current = _recentLogs.value.toMutableList()
                current.add(0, entry)
                if (current.size > MAX_RECENT_LOGS) {
                    current.removeAt(current.size - 1)
                }
                _recentLogs.value = current
            }
        }

        /**
         * Read-only inspection explaining which rule category handles [rawDomain] without altering counters.
         */
        fun inspectDomainLookup(rawDomain: String): DomainLookupOutcome {
            val clean = rawDomain.trim().lowercase()
                .removePrefix("https://")
                .removePrefix("http://")
                .substringBefore("/")
                .trimEnd('.')

            if (clean.isEmpty() || !clean.contains('.')) {
                return DomainLookupOutcome(
                    domain = clean,
                    category = DomainCategory.INVALID,
                    title = "Enter a valid hostname",
                    detail = "Type a domain like www.google.co.in, pornhub.com, or wikipedia.org.",
                    isEditable = false
                )
            }

            val vipTarget = safeSearchManager.describeMatch(clean)
            if (vipTarget != null) {
                return DomainLookupOutcome(
                    domain = clean,
                    category = DomainCategory.SAFESEARCH_VIP,
                    title = "SafeSearch VIP",
                    detail = "Enforced automatically -> $vipTarget",
                    isEditable = false
                )
            }

            if (blocklistMatcher.isHardcodedAdultDomain(clean)) {
                val isSyncedOnly = blocklistMatcher.isSyncedAdultDomain(clean) &&
                    !blocklistMatcher.isImmutableSeedAdultDomain(clean)
                return if (isSyncedOnly) {
                    val matchedRule = blocklistMatcher.isBlocked(clean).matchedRule ?: clean
                    DomainLookupOutcome(
                        domain = clean,
                        category = DomainCategory.ADULT_SHIELD,
                        title = "Open-Source Adult Filter",
                        detail = "Blocked permanently via local 0.0.0.0 sinkhole ($matchedRule). Cannot be allowlisted.",
                        isEditable = false
                    )
                } else {
                    DomainLookupOutcome(
                        domain = clean,
                        category = DomainCategory.ADULT_SHIELD,
                        title = "Adult Shield (Immutable)",
                        detail = "Blocked permanently via local 0.0.0.0 sinkhole. Cannot be allowlisted.",
                        isEditable = false
                    )
                }
            }

            val blockRes = blocklistMatcher.isBlocked(clean)
            if (blockRes.isBlocked) {
                val isCustomRule = blockRes.reason == "Custom User Blocklist"
                return if (isCustomRule) {
                    DomainLookupOutcome(
                        domain = clean,
                        category = DomainCategory.CUSTOM_RULE,
                        title = "Custom User Rule",
                        detail = "Blocked via 0.0.0.0 sinkhole unless Temporary Bypass or removal completes.",
                        isEditable = true
                    )
                } else {
                    DomainLookupOutcome(
                        domain = clean,
                        category = DomainCategory.ADULT_SHIELD,
                        title = "Built-in Tracker & Ad Shield",
                        detail = "Blocked via local 0.0.0.0 sinkhole (${blockRes.matchedRule ?: clean}).",
                        isEditable = false
                    )
                }
            }

            return DomainLookupOutcome(
                domain = clean,
                category = DomainCategory.ALLOWED,
                title = "Allowed",
                detail = "Clean domain resolved upstream via ${_activeUpstreamLabel.value}.",
                isEditable = false
            )
        }

        /**
         * Evaluates a domain through the exact 3-tier DNS pipeline and logs it to the live Telemetry Stream.
         */
        fun simulateDnsPipelineLookup(domain: String): DnsLogEntry {
            val clean = domain.trim().lowercase().removePrefix("https://").removePrefix("http://").substringBefore("/").trimEnd('.')
            val total = _totalQueries.incrementAndGet()
            totalQueriesCount.value = total

            // Tier 1: SafeSearch VIP check (uses full SafeSearchManager matcher)
            val vipTarget = safeSearchManager.describeMatch(clean)
            if (vipTarget != null) {
                val safeCount = _safeSearchQueries.incrementAndGet()
                safeSearchQueriesCount.value = safeCount
                val reason = "Tier 1: Forced Strict SafeSearch -> $vipTarget"
                val entry = DnsLogEntry(
                    domain = clean,
                    recordType = "SafeSearch VIP",
                    isBlocked = false,
                    isSafeSearchRewritten = true,
                    reason = reason
                )
                recordDnsDecision(clean, entry.recordType, entry.isBlocked, entry.isSafeSearchRewritten, reason)
                statsManager?.recordDnsQuery(isBlocked = false, isSafeSearch = true)
                return _recentLogs.value.firstOrNull() ?: entry
            }

            // Tier 2: Blocklist & Custom Shield check
            val blockRes = blocklistMatcher.isBlocked(clean)
            if (blockRes.isBlocked) {
                val blockedCount = _blockedQueries.incrementAndGet()
                blockedQueriesCount.value = blockedCount
                val reason = "Tier 2 Sinkhole: ${blockRes.reason} -> 0.0.0.0"
                val entry = DnsLogEntry(
                    domain = clean,
                    recordType = "Blocked (0.0.0.0)",
                    isBlocked = true,
                    isSafeSearchRewritten = false,
                    reason = reason
                )
                recordDnsDecision(clean, entry.recordType, entry.isBlocked, entry.isSafeSearchRewritten, reason)
                statsManager?.recordDnsQuery(isBlocked = true, isSafeSearch = false)
                return _recentLogs.value.firstOrNull() ?: entry
            }

            // Tier 3: Allowed via Family DNS
            val allowedCount = _allowedQueries.incrementAndGet()
            allowedQueriesCount.value = allowedCount
            val reason = "Tier 3 Allowed: Clean domain resolved via ${_activeUpstreamLabel.value}"
            val entry = DnsLogEntry(
                domain = clean,
                recordType = "Allowed (1.1.1.3)",
                isBlocked = false,
                isSafeSearchRewritten = false,
                reason = reason
            )
            recordDnsDecision(clean, entry.recordType, entry.isBlocked, entry.isSafeSearchRewritten, reason)
            statsManager?.recordDnsQuery(isBlocked = false, isSafeSearch = false)
            return _recentLogs.value.firstOrNull() ?: entry
        }

        fun formatSpeed(bytesPerSec: Long): String {
            return when {
                bytesPerSec >= 1_048_576L -> String.format(Locale.US, "%.1f MB/s", bytesPerSec / 1_048_576.0)
                bytesPerSec >= 1_024L -> String.format(Locale.US, "%.1f KB/s", bytesPerSec / 1_024.0)
                else -> "$bytesPerSec B/s"
            }
        }

        fun formatBytes(bytes: Long): String {
            return when {
                bytes >= 1_073_741_824L -> String.format(Locale.US, "%.2f GB", bytes / 1_073_741_824.0)
                bytes >= 1_048_576L -> String.format(Locale.US, "%.1f MB", bytes / 1_048_576.0)
                bytes >= 1_024L -> String.format(Locale.US, "%.1f KB", bytes / 1_024.0)
                else -> "$bytes B"
            }
        }

        fun start(context: Context) {
            try {
                if (prepare(context) != null) {
                    Log.w(TAG, "Cannot start DnsBlockerVpnService: VPN consent not granted.")
                    return
                }
                val intent = Intent(context, DnsBlockerVpnService::class.java).apply {
                    action = ACTION_START
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            } catch (t: Throwable) {
                Log.e(TAG, "Error starting DnsBlockerVpnService", t)
                CrashGuardManager.recordHandledException("DnsBlockerVpnService.start", t, autoRecovered = true)
            }
        }

        fun stop(context: Context) {
            try {
                if (!_isRunning.value) {
                    context.stopService(Intent(context, DnsBlockerVpnService::class.java))
                    return
                }
                val intent = Intent(context, DnsBlockerVpnService::class.java).apply {
                    action = ACTION_STOP
                }
                context.startService(intent)
            } catch (t: Throwable) {
                try {
                    context.stopService(Intent(context, DnsBlockerVpnService::class.java))
                } catch (ignored: Throwable) {
                }
                CrashGuardManager.recordHandledException("DnsBlockerVpnService.stop", t, autoRecovered = true)
            }
        }
    }
}

enum class DomainCategory {
    SAFESEARCH_VIP,
    ADULT_SHIELD,
    CUSTOM_RULE,
    ALLOWED,
    INVALID
}

data class DomainLookupOutcome(
    val domain: String,
    val category: DomainCategory,
    val title: String,
    val detail: String,
    val isEditable: Boolean
)

