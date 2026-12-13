package com.zevbuild.zevblock.core.stats

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import android.util.Log
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.core.security.TamperLockManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * ProtectionStatsManager:
 * Persists, aggregates, and visualizes daily and weekly protection activity.
 *
 * Security Principles:
 * 1. Tamper-Proof Tracking: Every DNS sinkhole event, screen intercept, incognito attempt,
 *    and chat warning is permanently aggregated into daily records.
 * 2. Immutable History: Statistics cannot be reset without Partner TOTP verification.
 * 3. Streak Integrity: Tracks active protection days instead of passively aging install time.
 */
class ProtectionStatsManager(
    context: Context,
    private val tamperLockManager: TamperLockManager
) {

    private val appContext: Context = context.applicationContext
    private val backing: SharedStatsBacking = getOrCreateBacking(appContext)
    private val prefs: SharedPreferences = backing.prefs

    val past7Days: StateFlow<List<DayStat>> = backing.past7Days
    val todayStat: StateFlow<DayStat> = backing.todayStat
    val allTimeTotalBlocks: StateFlow<Long> = backing.allTimeTotalBlocks
    val streakDays: StateFlow<Int> = backing.streakDays

    init {
        AppLogger.init(appContext)
        synchronized(backing.lock) {
            ensureStreakInitializedLocked()
            refreshStatsLocked()
        }
    }

    private fun getTodayDateString(): String {
        return synchronized(backing.formatLock) {
            backing.dateFormat.format(Date())
        }
    }

    private fun getDateStringDaysAgo(daysAgo: Int): String {
        val cal = Calendar.getInstance()
        cal.add(Calendar.DAY_OF_YEAR, -daysAgo)
        return synchronized(backing.formatLock) {
            backing.dateFormat.format(cal.time)
        }
    }

    private fun ensureStreakInitializedLocked() {
        if (!prefs.contains(KEY_STREAK_START_TIMESTAMP)) {
            val now = System.currentTimeMillis()
            prefs.edit()
                .putLong(KEY_STREAK_START_TIMESTAMP, now)
                .putLong(KEY_FIRST_INSTALL_TIMESTAMP, now)
                .putString(KEY_LAST_ACTIVE_DATE, getTodayDateString())
                .apply()
        }
    }

    private fun markActiveDayLocked() {
        val todayStr = getTodayDateString()
        val lastActive = prefs.getString(KEY_LAST_ACTIVE_DATE, null)
        if (lastActive == todayStr) return

        val yesterdayStr = getDateStringDaysAgo(1)
        val now = System.currentTimeMillis()
        val editor = prefs.edit().putString(KEY_LAST_ACTIVE_DATE, todayStr)

        if (lastActive != null && lastActive != yesterdayStr) {
            // Streak had an inactive gap of >= 1 full calendar day; restart streak from today
            editor.putLong(KEY_STREAK_START_TIMESTAMP, now)
        } else if (!prefs.contains(KEY_STREAK_START_TIMESTAMP)) {
            editor.putLong(KEY_STREAK_START_TIMESTAMP, now)
        }
        editor.apply()
    }

    fun recordActiveProtectionHeartbeat() {
        synchronized(backing.lock) {
            markActiveDayLocked()
            refreshStatsLocked()
        }
    }

    fun recordDnsQuery(isBlocked: Boolean, isSafeSearch: Boolean) {
        synchronized(backing.lock) {
            backing.pendingTotalQueries++
            if (isBlocked) {
                backing.pendingDnsBlocked++
            }
            if (isSafeSearch) {
                backing.pendingSafeSearch++
            }
            markActiveDayLocked()

            val now = SystemClock.elapsedRealtime()
            if (now - backing.lastDnsFlushTime >= DNS_FLUSH_INTERVAL_MS) {
                flushDnsCountersLocked()
            }
        }
    }

    fun flushDnsCounters() {
        synchronized(backing.lock) {
            flushDnsCountersLocked()
        }
    }

    private fun flushDnsCountersLocked() {
        backing.lastDnsFlushTime = SystemClock.elapsedRealtime()
        if (backing.pendingTotalQueries == 0L &&
            backing.pendingDnsBlocked == 0L &&
            backing.pendingSafeSearch == 0L
        ) {
            return
        }

        val totalToAdd = backing.pendingTotalQueries
        val blockedToAdd = backing.pendingDnsBlocked
        val safeSearchToAdd = backing.pendingSafeSearch

        backing.pendingTotalQueries = 0L
        backing.pendingDnsBlocked = 0L
        backing.pendingSafeSearch = 0L

        val today = getTodayDateString()
        val record = getDayRecordLocked(today)

        record.totalQueries += totalToAdd
        record.dnsBlocked += blockedToAdd
        record.safeSearchRewrites += safeSearchToAdd

        if (totalToAdd > 0L) {
            addCumulativeLocked(KEY_CUMULATIVE_TOTAL_QUERIES, totalToAdd)
        }
        if (blockedToAdd > 0L) {
            addCumulativeLocked(KEY_CUMULATIVE_DNS_BLOCKED, blockedToAdd)
        }
        if (safeSearchToAdd > 0L) {
            addCumulativeLocked(KEY_CUMULATIVE_SAFESEARCH, safeSearchToAdd)
        }

        saveDayRecordLocked(today, record)
        refreshStatsLocked()
    }

    fun recordScreenBlock() {
        synchronized(backing.lock) {
            if (backing.pendingTotalQueries > 0L ||
                backing.pendingDnsBlocked > 0L ||
                backing.pendingSafeSearch > 0L
            ) {
                flushDnsCountersLocked()
            }
            markActiveDayLocked()
            val today = getTodayDateString()
            val record = getDayRecordLocked(today)
            record.screenNsfwBlocked++
            incrementCumulativeLocked(KEY_CUMULATIVE_SCREEN_NSFW)
            saveDayRecordLocked(today, record)
            refreshStatsLocked()
        }
    }

    fun recordIncognitoBlock() {
        synchronized(backing.lock) {
            if (backing.pendingTotalQueries > 0L ||
                backing.pendingDnsBlocked > 0L ||
                backing.pendingSafeSearch > 0L
            ) {
                flushDnsCountersLocked()
            }
            markActiveDayLocked()
            val today = getTodayDateString()
            val record = getDayRecordLocked(today)
            record.incognitoBlocked++
            incrementCumulativeLocked(KEY_CUMULATIVE_INCOGNITO)
            saveDayRecordLocked(today, record)
            refreshStatsLocked()
        }
    }

    fun recordChatWarning() {
        synchronized(backing.lock) {
            if (backing.pendingTotalQueries > 0L ||
                backing.pendingDnsBlocked > 0L ||
                backing.pendingSafeSearch > 0L
            ) {
                flushDnsCountersLocked()
            }
            markActiveDayLocked()
            val today = getTodayDateString()
            val record = getDayRecordLocked(today)
            record.chatWarnings++
            incrementCumulativeLocked(KEY_CUMULATIVE_CHAT_WARNINGS)
            saveDayRecordLocked(today, record)
            refreshStatsLocked()
        }
    }

    fun recordSettingsTamper() {
        synchronized(backing.lock) {
            if (backing.pendingTotalQueries > 0L ||
                backing.pendingDnsBlocked > 0L ||
                backing.pendingSafeSearch > 0L
            ) {
                flushDnsCountersLocked()
            }
            markActiveDayLocked()
            val today = getTodayDateString()
            val record = getDayRecordLocked(today)
            record.settingsTamperBlocked++
            incrementCumulativeLocked(KEY_CUMULATIVE_SETTINGS_TAMPER)
            saveDayRecordLocked(today, record)
            refreshStatsLocked()
        }
    }

    fun refreshStats() {
        synchronized(backing.lock) {
            refreshStatsLocked()
        }
    }

    fun get7DaySummary(): CategorySummary7d {
        val days = synchronized(backing.lock) {
            backing.past7Days.value
        }
        val dns = days.sumOf { it.dnsBlocked }.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val screen = days.sumOf { it.screenBlocked }.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val incognito = days.sumOf { it.incognitoBlocked }.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val chat = days.sumOf { it.chatWarnings }.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val settings = days.sumOf { it.settingsBlocked }.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val total = (dns.toLong() + screen + incognito + chat + settings)
            .coerceAtMost(Int.MAX_VALUE.toLong())
            .toInt()
        return CategorySummary7d(
            totalBlocks = total,
            dnsBlocked = dns,
            screenBlocked = screen,
            incognitoBlocked = incognito,
            chatWarnings = chat,
            settingsBlocked = settings
        )
    }

    private fun refreshStatsLocked() {
        val pastDaysList = mutableListOf<DayStat>()
        val todayStr = getTodayDateString()
        val yesterdayStr = getDateStringDaysAgo(1)

        // Generate past 7 days (from 6 days ago up to today)
        for (i in 6 downTo 0) {
            val cal = Calendar.getInstance()
            cal.add(Calendar.DAY_OF_YEAR, -i)
            val dateStr = synchronized(backing.formatLock) { backing.dateFormat.format(cal.time) }
            val dayName = if (dateStr == todayStr) "Today" else synchronized(backing.formatLock) { backing.dayNameFormat.format(cal.time) }

            val rec = getDayRecordLocked(dateStr)
            val totalBlocks = rec.dnsBlocked + rec.screenNsfwBlocked + rec.incognitoBlocked + rec.chatWarnings + rec.settingsTamperBlocked

            val stat = DayStat(
                dayLabel = dayName,
                dateStr = dateStr,
                totalBlocks = totalBlocks,
                dnsBlocked = rec.dnsBlocked,
                screenBlocked = rec.screenNsfwBlocked,
                incognitoBlocked = rec.incognitoBlocked,
                chatWarnings = rec.chatWarnings,
                settingsBlocked = rec.settingsTamperBlocked
            )
            pastDaysList.add(stat)

            if (dateStr == todayStr) {
                backing._todayStat.value = stat
            }
        }

        backing._past7Days.value = pastDaysList

        // Calculate all-time blocks
        val dns = prefs.getLong(KEY_CUMULATIVE_DNS_BLOCKED, 0L)
        val screen = prefs.getLong(KEY_CUMULATIVE_SCREEN_NSFW, 0L)
        val incognito = prefs.getLong(KEY_CUMULATIVE_INCOGNITO, 0L)
        val chat = prefs.getLong(KEY_CUMULATIVE_CHAT_WARNINGS, 0L)
        val settings = prefs.getLong(KEY_CUMULATIVE_SETTINGS_TAMPER, 0L)
        backing._allTimeTotalBlocks.value = dns + screen + incognito + chat + settings

        // Calculate honest active Protection Streak in Days
        val now = System.currentTimeMillis()
        val lastActiveDate = prefs.getString(KEY_LAST_ACTIVE_DATE, null)
        val hasRecentDayRecord = prefs.contains("stats_$todayStr") || prefs.contains("stats_$yesterdayStr")
        val hasAnyHistoricalStats = prefs.all.keys.any { it.startsWith("stats_") }
        val isActiveRecently = when {
            lastActiveDate == todayStr || lastActiveDate == yesterdayStr -> true
            lastActiveDate != null -> false
            hasRecentDayRecord -> true
            hasAnyHistoricalStats -> false
            else -> TimeUnit.MILLISECONDS.toDays((now - prefs.getLong(KEY_FIRST_INSTALL_TIMESTAMP, now)).coerceAtLeast(0L)) == 0L
        }

        backing._streakDays.value = if (!isActiveRecently) {
            0
        } else {
            val streakStart = prefs.getLong(KEY_STREAK_START_TIMESTAMP, now)
            val daysElapsed = TimeUnit.MILLISECONDS.toDays((now - streakStart).coerceAtLeast(0L)) + 1
            daysElapsed.toInt().coerceAtLeast(1)
        }
    }

    /**
     * Resets statistics only upon successful Partner TOTP authorization.
     */
    fun resetStatsWithPartner(totpCode: String): Boolean {
        if (!tamperLockManager.verifyPartnerTotp(totpCode)) {
            Log.w(TAG, "Unauthorized attempt to reset protection statistics")
            AppLogger.w(LogCategory.SECURITY, TAG, "Unauthorized stats reset attempt rejected")
            return false
        }

        synchronized(backing.lock) {
            backing.pendingTotalQueries = 0L
            backing.pendingDnsBlocked = 0L
            backing.pendingSafeSearch = 0L
            backing.lastDnsFlushTime = 0L

            val now = System.currentTimeMillis()
            prefs.edit()
                .clear()
                .putLong(KEY_STREAK_START_TIMESTAMP, now)
                .putLong(KEY_FIRST_INSTALL_TIMESTAMP, now)
                .putString(KEY_LAST_ACTIVE_DATE, getTodayDateString())
                .commit()

            refreshStatsLocked()
        }
        Log.i(TAG, "Protection statistics successfully reset with Partner TOTP verification.")
        AppLogger.i(LogCategory.SECURITY, TAG, "Protection statistics reset with Partner TOTP")
        return true
    }

    fun addCumulative(key: String, by: Long) {
        synchronized(backing.lock) {
            addCumulativeLocked(key, by)
        }
    }

    private fun addCumulativeLocked(key: String, by: Long) {
        if (by <= 0L) return
        val current = prefs.getLong(key, 0L)
        prefs.edit().putLong(key, current + by).apply()
    }

    private fun incrementCumulativeLocked(key: String) {
        addCumulativeLocked(key, 1L)
    }

    private fun getDayRecordLocked(dateStr: String): RawDayRecord {
        val raw = prefs.getString("stats_$dateStr", null)
        if (raw == null) {
            return RawDayRecord(dateStr)
        }
        return try {
            val json = JSONObject(raw)
            RawDayRecord(
                dateStr = dateStr,
                totalQueries = json.optLong("totalQueries", 0L),
                dnsBlocked = json.optLong("dnsBlocked", 0L),
                safeSearchRewrites = json.optLong("safeSearchRewrites", 0L),
                screenNsfwBlocked = json.optLong("screenNsfwBlocked", 0L),
                incognitoBlocked = json.optLong("incognitoBlocked", 0L),
                chatWarnings = json.optLong("chatWarnings", 0L),
                settingsTamperBlocked = json.optLong("settingsTamperBlocked", 0L)
            )
        } catch (e: Exception) {
            RawDayRecord(dateStr)
        }
    }

    private fun saveDayRecordLocked(dateStr: String, record: RawDayRecord) {
        try {
            val json = JSONObject().apply {
                put("date", record.dateStr)
                put("totalQueries", record.totalQueries)
                put("dnsBlocked", record.dnsBlocked)
                put("safeSearchRewrites", record.safeSearchRewrites)
                put("screenNsfwBlocked", record.screenNsfwBlocked)
                put("incognitoBlocked", record.incognitoBlocked)
                put("chatWarnings", record.chatWarnings)
                put("settingsTamperBlocked", record.settingsTamperBlocked)
            }
            prefs.edit().putString("stats_$dateStr", json.toString()).apply()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to save daily record for $dateStr", e)
            AppLogger.e(LogCategory.SYSTEM, TAG, "Failed saving daily stats record", e)
        }
    }

    private class SharedStatsBacking(val appContext: Context) {
        val lock = Any()
        val formatLock = Any()
        val prefs: SharedPreferences = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val dateFormat = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        val dayNameFormat = SimpleDateFormat("EEE", Locale.US)

        val _past7Days = MutableStateFlow<List<DayStat>>(emptyList())
        val past7Days: StateFlow<List<DayStat>> = _past7Days.asStateFlow()

        val _todayStat = MutableStateFlow(
            DayStat("Today", synchronized(formatLock) { dateFormat.format(Date()) }, 0, 0, 0, 0, 0, 0)
        )
        val todayStat: StateFlow<DayStat> = _todayStat.asStateFlow()

        val _allTimeTotalBlocks = MutableStateFlow(0L)
        val allTimeTotalBlocks: StateFlow<Long> = _allTimeTotalBlocks.asStateFlow()

        val _streakDays = MutableStateFlow(1)
        val streakDays: StateFlow<Int> = _streakDays.asStateFlow()

        var pendingTotalQueries: Long = 0L
        var pendingDnsBlocked: Long = 0L
        var pendingSafeSearch: Long = 0L
        var lastDnsFlushTime: Long = 0L
    }

    companion object {
        private const val TAG = "ProtectionStatsManager"
        private const val PREFS_NAME = "zevblock_protection_stats_prefs"

        private const val DNS_FLUSH_INTERVAL_MS = 10_000L // 10 seconds

        private const val KEY_STREAK_START_TIMESTAMP = "streak_start_timestamp"
        private const val KEY_FIRST_INSTALL_TIMESTAMP = "first_install_timestamp"
        private const val KEY_LAST_ACTIVE_DATE = "last_active_date"

        private const val KEY_CUMULATIVE_TOTAL_QUERIES = "cum_total_queries"
        private const val KEY_CUMULATIVE_DNS_BLOCKED = "cum_dns_blocked"
        private const val KEY_CUMULATIVE_SAFESEARCH = "cum_safe_search"
        private const val KEY_CUMULATIVE_SCREEN_NSFW = "cum_screen_nsfw"
        private const val KEY_CUMULATIVE_INCOGNITO = "cum_incognito"
        private const val KEY_CUMULATIVE_CHAT_WARNINGS = "cum_chat_warnings"
        private const val KEY_CUMULATIVE_SETTINGS_TAMPER = "cum_settings_tamper"

        private val backingLock = Any()
        @Volatile
        private var sharedBacking: SharedStatsBacking? = null

        @Volatile
        private var singletonManager: ProtectionStatsManager? = null

        private fun getOrCreateBacking(appContext: Context): SharedStatsBacking {
            val current = sharedBacking
            if (current != null && current.appContext === appContext) {
                return current
            }
            return synchronized(backingLock) {
                val again = sharedBacking
                if (again != null && again.appContext === appContext) {
                    again
                } else {
                    SharedStatsBacking(appContext).also { sharedBacking = it }
                }
            }
        }

        fun getInstance(context: Context, tamperLockManager: TamperLockManager): ProtectionStatsManager {
            val appCtx = context.applicationContext
            val current = singletonManager
            if (current != null && current.appContext === appCtx) {
                return current
            }
            return synchronized(backingLock) {
                val again = singletonManager
                if (again != null && again.appContext === appCtx) {
                    again
                } else {
                    ProtectionStatsManager(appCtx, tamperLockManager).also { singletonManager = it }
                }
            }
        }
    }
}

data class CategorySummary7d(
    val totalBlocks: Int,
    val dnsBlocked: Int,
    val screenBlocked: Int,
    val incognitoBlocked: Int,
    val chatWarnings: Int,
    val settingsBlocked: Int
)

data class DayStat(
    val dayLabel: String,
    val dateStr: String,
    val totalBlocks: Long,
    val dnsBlocked: Long,
    val screenBlocked: Long,
    val incognitoBlocked: Long,
    val chatWarnings: Long,
    val settingsBlocked: Long
)

internal data class RawDayRecord(
    val dateStr: String,
    var totalQueries: Long = 0L,
    var dnsBlocked: Long = 0L,
    var safeSearchRewrites: Long = 0L,
    var screenNsfwBlocked: Long = 0L,
    var incognitoBlocked: Long = 0L,
    var chatWarnings: Long = 0L,
    var settingsTamperBlocked: Long = 0L
)
