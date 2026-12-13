package com.zevbuild.zevblock.core.diagnostics

import android.content.Context
import android.content.SharedPreferences
import android.os.Process
import android.os.SystemClock
import android.util.Log
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import kotlin.system.exitProcess

data class DiagnosticLogEntry(
    val id: Long = System.currentTimeMillis(),
    val timestampFormatted: String,
    val source: String,
    val summary: String,
    val stackTrace: String,
    val autoRecovered: Boolean = true
)

/**
 * CrashGuardManager:
 * - Installs a global uncaught exception safeguard & coroutine exception handler.
 * - Captures and persists background/service exceptions and auto-recovery events.
 * - Tracks cold/warm app launch speed and JVM memory health for the Tools diagnostic console.
 */
object CrashGuardManager {

    private const val TAG = "CrashGuardManager"
    private const val PREFS_NAME = "zevblock_crash_guard_prefs"
    private const val KEY_LOGS_JSON = "diagnostic_logs_json"
    private const val MAX_DIAGNOSTIC_LOGS = 25

    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val idGenerator = AtomicLong(System.currentTimeMillis() * 1000L)
    private val logGeneration = AtomicLong(0L)
    private val stateLock = Any()
    private val diskLock = Any()
    private val installLock = Any()

    @Volatile
    private var isInstalled = false

    @Volatile
    private var persistedLogsLoaded = false

    @Volatile
    private var appContext: Context? = null

    private var defaultHandler: Thread.UncaughtExceptionHandler? = null

    private val _diagnosticLogs = MutableStateFlow<List<DiagnosticLogEntry>>(emptyList())
    val diagnosticLogs: StateFlow<List<DiagnosticLogEntry>> = _diagnosticLogs.asStateFlow()

    private val _lastStartupDurationMs = MutableStateFlow(12L)
    val lastStartupDurationMs: StateFlow<Long> = _lastStartupDurationMs.asStateFlow()

    private val _autoRecoveryCount = MutableStateFlow(0)
    val autoRecoveryCount: StateFlow<Int> = _autoRecoveryCount.asStateFlow()

    private val processStartElapsedMs = SystemClock.elapsedRealtime()

    /**
     * Safely initializes application context and [AppLogger] for background services
     * and broadcast receivers (e.g., on boot) even before an Activity is created.
     */
    fun initContext(context: Context) {
        val resolved = context.applicationContext ?: context
        var shouldLoad = false
        synchronized(installLock) {
            if (appContext == null) {
                appContext = resolved
            }
            if (!persistedLogsLoaded) {
                shouldLoad = true
            }
        }
        AppLogger.init(resolved)
        if (shouldLoad) {
            ioScope.launch {
                loadPersistedLogsOnce()
            }
        }
    }

    fun install(context: Context) {
        initContext(context)
        if (isInstalled) return
        synchronized(installLock) {
            if (isInstalled) return
            defaultHandler = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
                handleUncaughtException(thread, throwable)
            }
            isInstalled = true
        }
    }

    fun recordStartupComplete(activityStartElapsedMs: Long) {
        val duration = (SystemClock.elapsedRealtime() - activityStartElapsedMs).coerceAtLeast(1L)
        _lastStartupDurationMs.value = duration
        Log.i(TAG, "MainActivity interactive startup completed in ${duration}ms")
        AppLogger.i(LogCategory.SYSTEM, TAG, "MainActivity interactive startup completed in ${duration}ms")
    }

    fun coroutineExceptionHandler(source: String): CoroutineExceptionHandler {
        return CoroutineExceptionHandler { _, throwable ->
            recordHandledException(source, throwable, autoRecovered = true)
        }
    }

    fun recordHandledException(
        source: String,
        throwable: Throwable,
        autoRecovered: Boolean = true
    ) {
        val cleanSource = AppLogger.sanitizeTag(source)
        val cleanSummary = AppLogger.sanitize(
            "${throwable.javaClass.simpleName}: ${throwable.message ?: "Unexpected error"}"
        )
        val cleanTrace = AppLogger.sanitize(extractShortStackTrace(throwable))

        AppLogger.e(
            LogCategory.SYSTEM,
            TAG,
            "Handled error in [$cleanSource] (autoRecovered=$autoRecovered): ${throwable.javaClass.simpleName}",
            throwable
        )

        val entry = DiagnosticLogEntry(
            id = idGenerator.incrementAndGet(),
            timestampFormatted = formatTimestamp(System.currentTimeMillis()),
            source = cleanSource,
            summary = cleanSummary,
            stackTrace = cleanTrace,
            autoRecovered = autoRecovered
        )
        appendEntry(entry, persistSync = false)
    }

    fun recordServiceRecovery(source: String, detail: String) {
        val cleanSource = AppLogger.sanitizeTag(source)
        val cleanDetail = AppLogger.sanitize(detail)
        AppLogger.w(LogCategory.SYSTEM, TAG, "Service recovery [$cleanSource]: $cleanDetail")

        val entry = DiagnosticLogEntry(
            id = idGenerator.incrementAndGet(),
            timestampFormatted = formatTimestamp(System.currentTimeMillis()),
            source = cleanSource,
            summary = cleanDetail,
            stackTrace = "Auto-recovered safely without interrupting user session.",
            autoRecovered = true
        )
        appendEntry(entry, persistSync = false)
    }

    fun clearLogs() {
        val generation: Long
        synchronized(stateLock) {
            _diagnosticLogs.value = emptyList()
            _autoRecoveryCount.value = 0
            generation = logGeneration.incrementAndGet()
        }
        ioScope.launch {
            synchronized(diskLock) {
                if (logGeneration.get() == generation) {
                    getPrefs()?.edit()?.remove(KEY_LOGS_JSON)?.commit()
                }
            }
        }
    }

    fun getMemorySummaryMb(): String {
        return try {
            val runtime = Runtime.getRuntime()
            val usedMb = (runtime.totalMemory() - runtime.freeMemory()) / (1024 * 1024)
            val maxMb = runtime.maxMemory() / (1024 * 1024)
            "${usedMb}MB / ${maxMb}MB"
        } catch (_: Exception) {
            "Normal"
        }
    }

    fun buildDiagnosticReport(): String {
        val logs = _diagnosticLogs.value
        return buildString {
            appendLine("=== ZevBlock Crash Guard & Health Report ===")
            appendLine("Startup Time: ${_lastStartupDurationMs.value} ms")
            appendLine("Memory Usage: ${getMemorySummaryMb()}")
            appendLine("Auto-Recoveries: ${_autoRecoveryCount.value}")
            appendLine("Recorded Events (${logs.size}):")
            if (logs.isEmpty()) {
                appendLine("No crashes or service errors recorded. All systems healthy.")
            } else {
                for (item in logs) {
                    val statusTag = if (item.autoRecovered) "RECOVERED" else "FATAL"
                    appendLine("- [${item.timestampFormatted}] [$statusTag] [${item.source}] ${item.summary}")
                    appendLine("  ${item.stackTrace.replace("\n", " | ")}")
                }
            }
        }
    }

    internal fun handleUncaughtExceptionForTesting(
        thread: Thread,
        throwable: Throwable
    ) {
        processUncaughtException(thread, throwable, allowProcessKill = false)
    }

    private fun handleUncaughtException(thread: Thread, throwable: Throwable) {
        processUncaughtException(thread, throwable, allowProcessKill = true)
    }

    private fun processUncaughtException(
        thread: Thread,
        throwable: Throwable,
        allowProcessKill: Boolean
    ) {
        val isMainThread = thread.name == "main" || thread.id == 1L
        try {
            val cleanSummary = AppLogger.sanitize(
                "FATAL THREAD TERMINATION (${thread.name}): ${throwable.javaClass.simpleName}: ${throwable.message ?: "Uncaught exception"}"
            )
            val cleanTrace = AppLogger.sanitize(
                "Fatal thread termination: thread '${thread.name}' (id=${thread.id}) terminated.\n${extractShortStackTrace(throwable)}"
            )

            AppLogger.e(
                LogCategory.SYSTEM,
                TAG,
                "Fatal thread termination on '${thread.name}' (main=$isMainThread): ${throwable.javaClass.simpleName}",
                throwable
            )

            // Uncaught exceptions terminate the throwing thread permanently; never mark dead threads as auto-recovered.
            val entry = DiagnosticLogEntry(
                id = idGenerator.incrementAndGet(),
                timestampFormatted = formatTimestamp(System.currentTimeMillis()),
                source = AppLogger.sanitizeTag("Thread:${thread.name}"),
                summary = cleanSummary,
                stackTrace = cleanTrace,
                autoRecovered = false
            )
            appendEntry(entry, persistSync = true)
            AppLogger.flush(300L)

            if (!isMainThread) {
                Log.e(
                    TAG,
                    "Fatal thread termination on background thread '${thread.name}'. Recorded as unrecovered; keeping process alive."
                )
                return
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error inside CrashGuard uncaught handler", e)
        }

        if (!allowProcessKill) return

        val fallback = defaultHandler
        if (fallback != null) {
            fallback.uncaughtException(thread, throwable)
        } else {
            Process.killProcess(Process.myPid())
            exitProcess(10)
        }
    }

    private fun appendEntry(entry: DiagnosticLogEntry, persistSync: Boolean) {
        val generation: Long
        synchronized(stateLock) {
            val updated = (listOf(entry) + _diagnosticLogs.value).take(MAX_DIAGNOSTIC_LOGS)
            _diagnosticLogs.value = updated
            _autoRecoveryCount.value = updated.count { it.autoRecovered }
            generation = logGeneration.incrementAndGet()
        }

        if (persistSync) {
            saveLatestLogsLocked(expectedGeneration = null)
        } else {
            ioScope.launch {
                saveLatestLogsLocked(expectedGeneration = generation)
            }
        }
    }

    private fun loadPersistedLogsOnce() {
        synchronized(diskLock) {
            if (persistedLogsLoaded) return
            try {
                val prefs = getPrefs() ?: return
                val raw = prefs.getString(KEY_LOGS_JSON, null)
                persistedLogsLoaded = true
                if (raw.isNullOrBlank()) {
                    val preInitSnapshot = synchronized(stateLock) { _diagnosticLogs.value }
                    if (preInitSnapshot.isNotEmpty()) {
                        writeLogsToPrefsLocked(preInitSnapshot)
                    }
                    return
                }

                val arr = JSONArray(raw)
                val loaded = ArrayList<DiagnosticLogEntry>(arr.length())
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    loaded.add(
                        DiagnosticLogEntry(
                            id = obj.optLong("id", idGenerator.incrementAndGet()),
                            timestampFormatted = obj.optString("ts", ""),
                            source = AppLogger.sanitizeTag(obj.optString("src", "System")),
                            summary = AppLogger.sanitize(obj.optString("sum", "")),
                            stackTrace = AppLogger.sanitize(obj.optString("trace", "")),
                            autoRecovered = obj.optBoolean("rec", true)
                        )
                    )
                }

                var hasPreInitEntries = false
                synchronized(stateLock) {
                    val current = _diagnosticLogs.value
                    hasPreInitEntries = current.isNotEmpty()
                    val merged = LinkedHashMap<Long, DiagnosticLogEntry>(current.size + loaded.size)
                    for (item in current) {
                        merged[item.id] = item
                    }
                    for (item in loaded) {
                        merged.putIfAbsent(item.id, item)
                    }
                    val finalLogs = merged.values.take(MAX_DIAGNOSTIC_LOGS)
                    _diagnosticLogs.value = finalLogs
                    _autoRecoveryCount.value = finalLogs.count { it.autoRecovered }
                    logGeneration.incrementAndGet()
                }

                if (hasPreInitEntries) {
                    writeLogsToPrefsLocked(_diagnosticLogs.value)
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to load persisted diagnostic logs", e)
            }
        }
    }

    private fun saveLatestLogsLocked(expectedGeneration: Long?) {
        synchronized(diskLock) {
            val snapshot: List<DiagnosticLogEntry>
            synchronized(stateLock) {
                if (expectedGeneration != null && logGeneration.get() != expectedGeneration) {
                    // A newer state mutation already happened (and scheduled/completed its own write).
                    return
                }
                snapshot = _diagnosticLogs.value
            }
            writeLogsToPrefsLocked(snapshot)
        }
    }

    private fun writeLogsToPrefsLocked(logs: List<DiagnosticLogEntry>) {
        try {
            val prefs = getPrefs() ?: return
            val arr = JSONArray()
            for (item in logs.take(MAX_DIAGNOSTIC_LOGS)) {
                val obj = JSONObject().apply {
                    put("id", item.id)
                    put("ts", item.timestampFormatted)
                    put("src", item.source)
                    put("sum", item.summary)
                    put("trace", item.stackTrace)
                    put("rec", item.autoRecovered)
                }
                arr.put(obj)
            }
            prefs.edit().putString(KEY_LOGS_JSON, arr.toString()).commit()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to persist diagnostic logs", e)
        }
    }

    internal fun resetForTesting(clearContext: Boolean = false) {
        val gen: Long
        synchronized(stateLock) {
            _diagnosticLogs.value = emptyList()
            _autoRecoveryCount.value = 0
            gen = logGeneration.incrementAndGet()
        }
        synchronized(diskLock) {
            if (logGeneration.get() == gen) {
                getPrefs()?.edit()?.remove(KEY_LOGS_JSON)?.commit()
            }
            persistedLogsLoaded = false
        }
        if (clearContext) {
            synchronized(installLock) {
                appContext = null
                isInstalled = false
            }
        }
    }

    private fun getPrefs(): SharedPreferences? {
        return appContext?.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    private fun extractShortStackTrace(throwable: Throwable): String {
        return try {
            val sw = StringWriter()
            throwable.printStackTrace(PrintWriter(sw))
            sw.toString()
                .lineSequence()
                .take(5)
                .joinToString("\n")
        } catch (_: Exception) {
            throwable.toString()
        }
    }

    private fun formatTimestamp(ms: Long): String {
        return try {
            SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(ms))
        } catch (_: Exception) {
            ""
        }
    }
}
