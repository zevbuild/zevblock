package com.zevbuild.zevblock.accessibility

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.Toast
import androidx.core.app.NotificationCompat
import com.zevbuild.zevblock.R
import com.zevbuild.zevblock.core.accessibility.BrowserUrlExtractor
import com.zevbuild.zevblock.core.accessibility.NsfwContentDetector
import com.zevbuild.zevblock.core.accessibility.SettingsTamperGuard
import com.zevbuild.zevblock.core.accessibility.TrustedAppExemptions
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.CrashGuardManager
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import com.zevbuild.zevblock.core.rules.CustomShieldRuleManager
import com.zevbuild.zevblock.core.security.TamperLockManager
import com.zevbuild.zevblock.core.stats.ProtectionStatsManager
import com.zevbuild.zevblock.ui.overlay.OverlayManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicLong

/**
 * ShieldAccessibilityService:
 * Real-time window content scraper and anti-tamper enforcement service.
 * - Extracts URLs and search terms from 30+ mobile browsers.
 * - Detects NSFW keywords, adult URLs, and explicit search queries.
 * - Blocks Incognito / Private browsing windows.
 * - Intercepts unauthorized access to System Settings and Package Installer uninstall dialogs.
 * - Displays non-intrusive throttled heads-up warnings for explicit keywords in chat apps.
 * - Triggers GLOBAL_ACTION_BACK with a Jetpack Compose security warning overlay for browsers and settings.
 */
class ShieldAccessibilityService : AccessibilityService() {

    private val browserUrlExtractor = BrowserUrlExtractor()
    private val nsfwContentDetector: NsfwContentDetector
        get() = NsfwContentDetector.shared
    private val settingsTamperGuard = SettingsTamperGuard()
    private var lastChatWarningTime = 0L
    private val mainHandler = Handler(Looper.getMainLooper())
    private var lastKeywords: Set<String>? = null

    @Volatile
    private var dependenciesInitialized = false

    private var pendingPackageName: String? = null
    private val scanRunnable = Runnable {
        val pkg = pendingPackageName ?: return@Runnable
        scanWindow(pkg)
    }

    private var pendingSettingsPackageName: String? = null
    private val settingsScanRunnable = Runnable {
        val pkg = pendingSettingsPackageName ?: return@Runnable
        scanWindow(pkg)
    }

    private fun ensureDependencies() {
        if (dependenciesInitialized && statsManager != null && customRuleManager != null) {
            return
        }
        synchronized(this) {
            if (dependenciesInitialized && statsManager != null && customRuleManager != null) {
                return
            }
            val appCtx = applicationContext
            AppLogger.init(appCtx)
            CrashGuardManager.initContext(appCtx)
            ZevBlockPreferences.applyFromStorage(appCtx)
            val tamperLockManager = TamperLockManager(appCtx)
            if (statsManager == null) {
                statsManager = ProtectionStatsManager.getInstance(appCtx, tamperLockManager)
            }
            if (customRuleManager == null) {
                customRuleManager = CustomShieldRuleManager(
                    appCtx,
                    tamperLockManager,
                    com.zevbuild.zevblock.vpn.DnsBlockerVpnService.blocklistMatcher,
                    nsfwContentDetector
                )
            }
            dependenciesInitialized = true
        }
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        ensureDependencies()
        _isServiceActive.value = true
        Log.i(TAG, "ShieldAccessibilityService successfully connected and active.")
        AppLogger.i(LogCategory.ACCESSIBILITY, TAG, "Accessibility shield connected")
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return

        val packageName = event.packageName?.toString() ?: return

        // Skip exempt packages at the top of onAccessibilityEvent
        if (isExemptPackage(packageName)) return

        ensureDependencies()

        // Sync custom keywords only when the keyword set actually changed
        customRuleManager?.let {
            val currentKeywords = it.customKeywords.value
            if (currentKeywords != lastKeywords) {
                lastKeywords = currentKeywords.toSet()
                nsfwContentDetector.setCustomKeywords(currentKeywords)
            }
        }

        // Settings & PackageInstaller tamper events must never be dropped or delayed by 600ms
        if (SettingsTamperGuard.SETTINGS_PACKAGES.contains(packageName)) {
            if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                mainHandler.removeCallbacks(settingsScanRunnable)
                scanWindow(packageName)
            } else {
                pendingSettingsPackageName = packageName
                mainHandler.removeCallbacks(settingsScanRunnable)
                mainHandler.postDelayed(settingsScanRunnable, SETTINGS_DEBOUNCE_MS)
            }
            return
        }

        // Keep messaging-app typing check immediate, with stats/logs strictly inside 4s throttle
        if (isNsfwFilterEnabled && isChatWarningEnabled && isMessagingApp(packageName)) {
            try {
                val isBypassActive = TamperLockManager.isBypassActive(this)
                val eventTexts = event.text
                if (!eventTexts.isNullOrEmpty()) {
                    for (charSeq in eventTexts) {
                        val typed = charSeq?.toString()
                        if (!typed.isNullOrBlank()) {
                            val nsfwResult = nsfwContentDetector.analyze(typed)
                            val shouldWarn = if (isBypassActive) nsfwResult.category != "Custom Blocked Keyword" else true
                            if (nsfwResult.isNsfw && shouldWarn) {
                                handleThrottledChatWarning(packageName, nsfwResult.category, nsfwResult.matchedTerm)
                                return
                            }
                        }
                    }
                }

                val sourceNode = event.source
                if (sourceNode != null) {
                    try {
                        if (!sourceNode.isPassword) {
                            val sourceText = sourceNode.text?.toString()
                            if (!sourceText.isNullOrBlank()) {
                                val nsfwResult = nsfwContentDetector.analyze(sourceText)
                                val shouldWarn = if (isBypassActive) nsfwResult.category != "Custom Blocked Keyword" else true
                                if (nsfwResult.isNsfw && shouldWarn) {
                                    handleThrottledChatWarning(packageName, nsfwResult.category, nsfwResult.matchedTerm)
                                    return
                                }
                            }
                        }
                    } finally {
                        safeRecycle(sourceNode)
                    }
                }
            } catch (t: Throwable) {
                CrashGuardManager.recordHandledException("ShieldAccessibilityService.onEvent", t, autoRecovered = true)
                AppLogger.e(LogCategory.ACCESSIBILITY, TAG, "Error inspecting messaging event", t)
            }
        }

        // Debounce general window scans (400-1000ms policy) without cancelling pending Settings scans
        pendingPackageName = packageName
        mainHandler.removeCallbacks(scanRunnable)
        mainHandler.postDelayed(scanRunnable, WINDOW_DEBOUNCE_MS)
    }

    private fun handleThrottledChatWarning(packageName: String, category: String, matchedTerm: String?) {
        if (!showChatWarning(matchedTerm ?: "explicit keyword")) {
            return
        }
        Log.w(TAG, "Chat warning issued in $packageName (category=$category)")
        AppLogger.w(LogCategory.ACCESSIBILITY, TAG, "Chat safeguard warning issued ($packageName, category=$category)")
        val chatCount = _chatWarnings.incrementAndGet()
        chatWarningsCount.value = chatCount
        val nsfwCount = _nsfwBlocks.incrementAndGet()
        nsfwBlocksCount.value = nsfwCount
        logEvent(packageName, "Chat Safeguard Warning", "Category: $category")
        statsManager?.recordChatWarning()
    }

    private fun scanWindow(packageName: String) {
        val isBypassActive = TamperLockManager.isBypassActive(this)
        var rootNode: AccessibilityNodeInfo? = null

        try {
            rootNode = rootInActiveWindow

            // =================================================================
            // 1. BROWSER INSPECTION: Incognito & NSFW URL Extraction
            // =================================================================
            if (browserUrlExtractor.isSupportedBrowser(packageName)) {
                // A. Check for Incognito / Private Window (IMMUTABLE - never bypassed)
                if (isIncognitoBlockEnabled && browserUrlExtractor.isIncognitoOrPrivateWindow(packageName, rootNode)) {
                    Log.w(TAG, "Incognito mode detected in $packageName! Executing back action.")
                    AppLogger.w(LogCategory.ACCESSIBILITY, TAG, "Blocked incognito/private browser window ($packageName)")
                    performGlobalAction(GLOBAL_ACTION_BACK)
                    val incognitoCount = _incognitoBlocks.incrementAndGet()
                    incognitoBlocksCount.value = incognitoCount
                    logEvent(packageName, "Incognito Window Blocked", "Private browsing is disabled")
                    statsManager?.recordIncognitoBlock()
                    OverlayManager.triggerWarning(
                        this,
                        alertType = "Incognito Mode Blocked",
                        message = "Private and Incognito browsing is strictly prohibited under ZevBlock system safeguards.",
                        detail = "Package: $packageName",
                        category = "INCOGNITO GUARD",
                        streakDays = statsManager?.streakDays?.value ?: 0
                    )
                    return
                }

                // B. Extract URL / Search text & Check for NSFW content
                val extractedUrl = browserUrlExtractor.extractUrl(rootNode)
                if (!extractedUrl.isNullOrBlank() && isNsfwFilterEnabled) {
                    val nsfwResult = nsfwContentDetector.analyze(extractedUrl)
                    val shouldBlockNsfw = if (isBypassActive) {
                        nsfwResult.isNsfw && nsfwResult.category != "Custom Blocked Keyword"
                    } else {
                        nsfwResult.isNsfw
                    }
                    if (shouldBlockNsfw) {
                        Log.w(TAG, "NSFW content detected in $packageName (${nsfwResult.category})")
                        AppLogger.w(LogCategory.ACCESSIBILITY, TAG, "Blocked browser content ($packageName, category=${nsfwResult.category})")
                        performGlobalAction(GLOBAL_ACTION_BACK)
                        val nsfwCount = _nsfwBlocks.incrementAndGet()
                        nsfwBlocksCount.value = nsfwCount
                        logEvent(packageName, "NSFW Content Blocked", "Category: ${nsfwResult.category}")
                        statsManager?.recordScreenBlock()
                        OverlayManager.triggerWarning(
                            this,
                            alertType = "Pause & Stay Focused",
                            message = "Adult content or restricted search term detected (${nsfwResult.category}).",
                            detail = "App: $packageName",
                            category = if (nsfwResult.category == "Custom Blocked Keyword") "CUSTOM KEYWORD RULE" else "BUILT-IN ADULT SHIELD",
                            streakDays = statsManager?.streakDays?.value ?: 0
                        )
                        return
                    }
                }
            }

            // =================================================================
            // 2. SETTINGS & PACKAGE INSTALLER GUARD
            // =================================================================
            if (isSettingsGuardEnabled && !isBypassActive && SettingsTamperGuard.SETTINGS_PACKAGES.contains(packageName)) {
                val tamperEvent = settingsTamperGuard.inspect(packageName, null, rootNode)
                if (tamperEvent != null) {
                    Log.w(TAG, "Settings tamper detected: ${tamperEvent.target}")
                    AppLogger.w(LogCategory.ACCESSIBILITY, TAG, "Blocked tamper attempt: ${tamperEvent.target} ($packageName)")
                    performGlobalAction(GLOBAL_ACTION_BACK)
                    val settingsCount = _settingsBlocks.incrementAndGet()
                    settingsBlocksCount.value = settingsCount
                    logEvent(packageName, "Settings Tamper Blocked", tamperEvent.target)
                    statsManager?.recordSettingsTamper()
                    OverlayManager.triggerWarning(
                        this,
                        alertType = "Settings Access Restricted",
                        message = tamperEvent.reason,
                        detail = tamperEvent.target,
                        category = "SETTINGS PROTECTION",
                        streakDays = statsManager?.streakDays?.value ?: 0
                    )
                    return
                }
            }

            // =================================================================
            // 3. SYSTEM-WIDE ADULT CONTENT INSPECTION across any app
            // =================================================================
            if (isNsfwFilterEnabled && !isExemptPackage(packageName) && !SettingsTamperGuard.SETTINGS_PACKAGES.contains(packageName)) {
                if (isChatWarningEnabled && isMessagingApp(packageName)) {
                    val windowNsfw = inspectWindowForNsfw(rootNode, depth = 0)
                    val shouldWarn = if (windowNsfw != null) {
                        if (isBypassActive) windowNsfw.category != "Custom Blocked Keyword" else true
                    } else false

                    if (shouldWarn && windowNsfw != null) {
                        handleThrottledChatWarning(packageName, windowNsfw.category, windowNsfw.matchedTerm)
                        return
                    }
                } else if (!isMessagingApp(packageName)) {
                    val extractedUrl = browserUrlExtractor.extractUrl(rootNode)
                    if (!extractedUrl.isNullOrBlank()) {
                        val nsfwResult = nsfwContentDetector.analyze(extractedUrl)
                        val shouldBlockNsfw = if (isBypassActive) {
                            nsfwResult.isNsfw && nsfwResult.category != "Custom Blocked Keyword"
                        } else {
                            nsfwResult.isNsfw
                        }
                        if (shouldBlockNsfw) {
                            Log.w(TAG, "NSFW URL detected in $packageName (${nsfwResult.category})")
                            AppLogger.w(LogCategory.ACCESSIBILITY, TAG, "Blocked in-app URL ($packageName, category=${nsfwResult.category})")
                            performGlobalAction(GLOBAL_ACTION_BACK)
                            val nsfwCount = _nsfwBlocks.incrementAndGet()
                            nsfwBlocksCount.value = nsfwCount
                            logEvent(packageName, "Adult Content Blocked", "Category: ${nsfwResult.category}")
                            statsManager?.recordScreenBlock()
                            OverlayManager.triggerWarning(
                                this,
                                alertType = "Pause & Stay Focused",
                                message = "System-level adult content filter intercepted restricted content (${nsfwResult.category}).",
                                detail = "App: $packageName",
                                category = if (nsfwResult.category == "Custom Blocked Keyword") "CUSTOM KEYWORD RULE" else "BUILT-IN ADULT SHIELD",
                                streakDays = statsManager?.streakDays?.value ?: 0
                            )
                            return
                        }
                    } else if (shouldSkipScreenTextInspection(packageName)) {
                        AppLogger.d(
                            LogCategory.ACCESSIBILITY,
                            TAG,
                            "Skipped screen-text NSFW scan for exempt accounting/finance app ($packageName)"
                        )
                    } else {
                        val windowNsfw = inspectWindowForNsfw(rootNode, depth = 0)
                        val shouldBlockWindow = if (windowNsfw != null) {
                            if (isBypassActive) windowNsfw.category != "Custom Blocked Keyword" else true
                        } else false
                        if (shouldBlockWindow && windowNsfw != null) {
                            Log.w(TAG, "On-screen adult content detected in $packageName (${windowNsfw.category})")
                            AppLogger.w(LogCategory.ACCESSIBILITY, TAG, "Blocked on-screen adult content ($packageName, category=${windowNsfw.category})")
                            performGlobalAction(GLOBAL_ACTION_BACK)
                            val nsfwCount = _nsfwBlocks.incrementAndGet()
                            nsfwBlocksCount.value = nsfwCount
                            logEvent(packageName, "On-Screen Adult Content Blocked", "Category: ${windowNsfw.category}")
                            statsManager?.recordScreenBlock()
                            OverlayManager.triggerWarning(
                                this,
                                alertType = "Pause & Stay Focused",
                                message = "System safeguard intercepted explicit adult material on screen (${windowNsfw.category}).",
                                detail = "App: $packageName",
                                category = if (windowNsfw.category == "Custom Blocked Keyword") "CUSTOM KEYWORD RULE" else "BUILT-IN ADULT SHIELD",
                                streakDays = statsManager?.streakDays?.value ?: 0
                            )
                            return
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Error in accessibility event processing", t)
            CrashGuardManager.recordHandledException("ShieldAccessibilityService.scanWindow", t, autoRecovered = true)
            AppLogger.e(LogCategory.ACCESSIBILITY, TAG, "Error scanning accessibility window", t)
        } finally {
            safeRecycle(rootNode)
        }
    }

    private fun safeRecycle(node: AccessibilityNodeInfo?) {
        if (node == null) return
        try {
            @Suppress("DEPRECATION")
            node.recycle()
        } catch (_: Throwable) {
        }
    }

    internal fun shouldSkipScreenTextInspection(packageName: String): Boolean {
        return isAccountingAppExemptionEnabled &&
            TrustedAppExemptions.isScreenTextExemptApp(
                packageName,
                browserUrlExtractor::isSupportedBrowser
            )
    }

    private fun isExemptPackage(packageName: String): Boolean {
        if (packageName == this.packageName) return true
        if (packageName == "com.android.systemui") return true
        if (SettingsTamperGuard.SETTINGS_PACKAGES.contains(packageName)) return false
        if (browserUrlExtractor.isSupportedBrowser(packageName)) return false
        if (packageName.contains("launcher") || packageName.contains("inputmethod")) return true
        return false
    }

    private fun inspectWindowForNsfw(node: AccessibilityNodeInfo?, depth: Int): com.zevbuild.zevblock.core.accessibility.NsfwDetectionResult? {
        if (node == null || depth > 12) return null
        if (node.isPassword) return null

        val text = node.text?.toString()
        if (!text.isNullOrBlank()) {
            val res = nsfwContentDetector.analyze(text)
            if (res.isNsfw) return res
        }

        val desc = node.contentDescription?.toString()
        if (!desc.isNullOrBlank()) {
            val res = nsfwContentDetector.analyze(desc)
            if (res.isNsfw) return res
        }

        val count = node.childCount.coerceAtMost(24)
        for (i in 0 until count) {
            val child = node.getChild(i) ?: continue
            val found = try {
                inspectWindowForNsfw(child, depth + 1)
            } finally {
                safeRecycle(child)
            }
            if (found != null) return found
        }

        return null
    }

    override fun onInterrupt() {
        Log.w(TAG, "ShieldAccessibilityService interrupted")
        AppLogger.w(LogCategory.ACCESSIBILITY, TAG, "Accessibility shield interrupted")
    }

    override fun onUnbind(intent: Intent?): Boolean {
        mainHandler.removeCallbacks(scanRunnable)
        mainHandler.removeCallbacks(settingsScanRunnable)
        _isServiceActive.value = false
        Log.i(TAG, "ShieldAccessibilityService unbound")
        AppLogger.w(LogCategory.ACCESSIBILITY, TAG, "Accessibility shield unbound by system/user")
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        super.onDestroy()
        mainHandler.removeCallbacks(scanRunnable)
        mainHandler.removeCallbacks(settingsScanRunnable)
        _isServiceActive.value = false
        Log.i(TAG, "ShieldAccessibilityService destroyed")
        AppLogger.i(LogCategory.ACCESSIBILITY, TAG, "Accessibility shield destroyed")
    }

    private fun showChatWarning(matchedTerm: String): Boolean {
        val now = SystemClock.elapsedRealtime()
        if (lastChatWarningTime > 0L && now - lastChatWarningTime < CHAT_WARNING_THROTTLE_MS) {
            return false
        }
        lastChatWarningTime = now

        // 1. Show immediate Toast alert on UI Thread
        mainHandler.post {
            try {
                Toast.makeText(
                    applicationContext,
                    "⚠️ ZevBlock: Explicit keyword detected. Keep chats clean!",
                    Toast.LENGTH_SHORT
                ).show()
            } catch (e: Exception) {
                Log.e(TAG, "Failed to display chat warning toast", e)
            }
        }

        // 2. Post heads-up warning notification (never persist/log matchedTerm)
        try {
            val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            if (notificationManager != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    val channel = NotificationChannel(
                        CHAT_WARNING_CHANNEL_ID,
                        "ZevBlock Chat & Messaging Safeguard",
                        NotificationManager.IMPORTANCE_HIGH
                    ).apply {
                        description = "Displays non-intrusive warnings when vulgar or explicit keywords are detected in chat apps"
                    }
                    notificationManager.createNotificationChannel(channel)
                }

                val notification = NotificationCompat.Builder(this, CHAT_WARNING_CHANNEL_ID)
                    .setSmallIcon(R.drawable.ic_stat_zevblock_shield)
                    .setContentTitle("ZevBlock Accountability Reminder")
                    .setContentText("Explicit term '$matchedTerm' detected in chat. Keep conversations clean.")
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setAutoCancel(true)
                    .setTimeoutAfter(8000L)
                    .build()

                notificationManager.notify(CHAT_WARNING_NOTIFICATION_ID, notification)
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to post chat warning notification", e)
        }
        return true
    }

    private fun logEvent(packageName: String, title: String, detail: String) {
        val entry = AccessibilityLogEntry(
            packageName = packageName,
            actionTitle = title,
            detail = detail
        )
        val current = _recentEvents.value.toMutableList()
        current.add(0, entry)
        if (current.size > MAX_RECENT_EVENTS) {
            current.removeAt(current.size - 1)
        }
        _recentEvents.value = current
    }

    companion object {
        const val TAG = "ShieldAccessibility"
        private const val MAX_RECENT_EVENTS = 40
        private const val WINDOW_DEBOUNCE_MS = 600L
        private const val SETTINGS_DEBOUNCE_MS = 100L

        const val CHAT_WARNING_CHANNEL_ID = "zevblock_chat_warning_channel"
        private const val CHAT_WARNING_NOTIFICATION_ID = 3001
        private const val CHAT_WARNING_THROTTLE_MS = 4000L

        val CHAT_AND_MESSAGING_PACKAGES: Set<String> = setOf(
            // WhatsApp
            "com.whatsapp",
            "com.whatsapp.w4b",
            // Telegram
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "org.telegram.plus",
            // Signal
            "org.thoughtcrime.securesms",
            // SMS & RCS
            "com.google.android.apps.messaging",
            "com.samsung.android.messaging",
            // Messenger & Instagram
            "com.facebook.orca",
            "com.facebook.mlite",
            "com.instagram.android",
            // Discord & Slack
            "com.discord",
            "com.slack",
            // Snapchat
            "com.snapchat.android",
            // Viber, Line, WeChat, KakaoTalk
            "com.viber.voip",
            "jp.naver.line.android",
            "com.tencent.mm",
            "com.kakao.talk",
            // Google Meet / Chat / Hangouts
            "com.google.android.talk",
            // Skype
            "com.skype.raider"
        )

        fun isMessagingApp(packageName: String): Boolean {
            if (CHAT_AND_MESSAGING_PACKAGES.contains(packageName)) return true
            val lower = packageName.lowercase()
            return lower.startsWith("com.whatsapp") ||
                lower.startsWith("org.telegram") ||
                lower.startsWith("com.discord") ||
                lower.contains(".messaging") ||
                lower.endsWith(".im") ||
                lower.contains(".im.")
        }

        // Configurable Guard Toggles
        var isIncognitoBlockEnabled: Boolean = true
        var isNsfwFilterEnabled: Boolean = true
        var isChatWarningEnabled: Boolean = true
        var isSettingsGuardEnabled: Boolean = true
        @Volatile
        var isAccountingAppExemptionEnabled: Boolean = true

        private val _isServiceActive = MutableStateFlow(false)
        val isServiceActive: StateFlow<Boolean> = _isServiceActive.asStateFlow()

        private val _incognitoBlocks = AtomicLong(0L)
        val incognitoBlocksCount = MutableStateFlow(0L)

        private val _nsfwBlocks = AtomicLong(0L)
        val nsfwBlocksCount = MutableStateFlow(0L)

        private val _chatWarnings = AtomicLong(0L)
        val chatWarningsCount = MutableStateFlow(0L)

        private val _settingsBlocks = AtomicLong(0L)
        val settingsBlocksCount = MutableStateFlow(0L)

        private val _recentEvents = MutableStateFlow<List<AccessibilityLogEntry>>(emptyList())
        val recentEvents: StateFlow<List<AccessibilityLogEntry>> = _recentEvents.asStateFlow()

        var statsManager: ProtectionStatsManager? = null
        var customRuleManager: CustomShieldRuleManager? = null

        /**
         * Queries Android OS AccessibilityManager & Settings.Secure to verify true service state.
         */
        fun isEnabledInSystemSettings(context: Context): Boolean {
            return try {
                val appCtx = context.applicationContext
                val am = appCtx.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
                val enabledList = am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                val targetPkg = appCtx.packageName
                val targetCls = ShieldAccessibilityService::class.java.name
                val inManager = enabledList?.any {
                    val si = it.resolveInfo?.serviceInfo
                    si != null && si.packageName == targetPkg && si.name == targetCls
                } == true
                if (inManager) return true

                val enabledServices = Settings.Secure.getString(
                    appCtx.contentResolver,
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
                ) ?: return false
                val expectedFull = "$targetPkg/$targetCls"
                val expectedShort = "$targetPkg/.accessibility.ShieldAccessibilityService"
                enabledServices.split(':').any {
                    it.equals(expectedFull, ignoreCase = true) ||
                        it.equals(expectedShort, ignoreCase = true)
                }
            } catch (_: Throwable) {
                _isServiceActive.value
            }
        }

        /**
         * Synchronizes [_isServiceActive] with the real Android OS Accessibility service state.
         */
        fun syncServiceState(context: Context): Boolean {
            val active = isEnabledInSystemSettings(context)
            _isServiceActive.value = active
            return active
        }

        fun openAccessibilitySettings(context: Context) {
            val intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            context.startActivity(intent)
        }
    }
}

data class AccessibilityLogEntry(
    val timestamp: Long = System.currentTimeMillis(),
    val packageName: String,
    val actionTitle: String,
    val detail: String
)
