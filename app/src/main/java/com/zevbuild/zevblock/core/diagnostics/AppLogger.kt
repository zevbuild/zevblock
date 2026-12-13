package com.zevbuild.zevblock.core.diagnostics

import android.content.Context
import android.util.Log
import com.zevbuild.zevblock.BuildConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

enum class LogLevel(val shortTag: String, val label: String) {
    VERBOSE("V", "Verbose"),
    DEBUG("D", "Debug"),
    INFO("I", "Info"),
    WARN("W", "Warn"),
    ERROR("E", "Error");

    fun isAtLeast(minimum: LogLevel): Boolean = ordinal >= minimum.ordinal
}

enum class LogCategory(val label: String) {
    VPN("VPN"),
    DNS("DNS"),
    ACCESSIBILITY("Accessibility"),
    RULES("Rules"),
    SECURITY("Security"),
    UPDATER("Updater"),
    UI("UI"),
    SYSTEM("System")
}

data class LogEntry(
    val id: Long,
    val timestampMs: Long,
    val level: LogLevel,
    val category: LogCategory,
    val tag: String,
    val message: String,
    val throwable: String? = null
) {
    fun formatTimestamp(pattern: String = "HH:mm:ss.SSS"): String {
        return try {
            SimpleDateFormat(pattern, Locale.US).format(Date(timestampMs))
        } catch (_: Exception) {
            ""
        }
    }

    fun toDisplayLine(): String {
        val ts = formatTimestamp()
        val base = "$ts [${level.shortTag}/${category.label}] [$tag] $message"
        return if (throwable.isNullOrBlank()) {
            base
        } else {
            "$base\n$throwable"
        }
    }
}

/**
 * Thread-safe, privacy-preserving on-device logger backed by an in-memory ring buffer
 * (`StateFlow<List<LogEntry>>`, max 400 entries) and a single-thread async writer to [LogStore].
 */
object AppLogger {

    const val MAX_MEMORY_ENTRIES = 400
    private const val MAX_TAG_LENGTH = 64
    private const val MAX_THROWABLE_LINES = 20
    private const val MAX_THROWABLE_CHARS = 2000
    private const val WRITE_CHANNEL_CAPACITY = 4096

    private val OTPAUTH_REGEX = Regex("""(?i)otpauth://[^\s"'<>\]\)]+""")
    private val HTTP_URL_REGEX = Regex("""(?i)(?:https?|wss?|ftp)://[^\s"'<>\]\)]+""")
    private val WWW_URL_REGEX = Regex("""(?i)\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[^\s"'<>\]\)]*)?""")
    private val SENSITIVE_QUERY_PARAM_REGEX =
        Regex("""(?i)([?&](?:q|query|search_query|p|text|secret|token|password|passcode|key)=)([^&\s"']+)""")
    private val SENSITIVE_KV_REGEX =
        Regex("""(?i)\b(secret|totp_secret|partner_secret|unlock_secret|seed|password|passcode)\s*[:=]\s*[^\s,;'"\)]+""")
    private val OTP_SIX_DIGIT_REGEX = Regex("""\b\d{6}\b""")

    private sealed interface LogCommand {
        data class Hydrate(val generation: Long) : LogCommand
        data class Write(val entry: LogEntry, val generation: Long) : LogCommand
        data object Clear : LogCommand
        data class Flush(val deferred: CompletableDeferred<Unit>) : LogCommand
    }

    private val idGenerator = AtomicLong(System.currentTimeMillis() * 1000L)
    private val clearGeneration = AtomicLong(0L)
    private val initLock = Any()
    private val bufferLock = Any()

    @Volatile
    private var initialized = false

    private val ringBuffer = ArrayDeque<LogEntry>(MAX_MEMORY_ENTRIES)
    private val _logs = MutableStateFlow<List<LogEntry>>(emptyList())
    val logs: StateFlow<List<LogEntry>> = _logs.asStateFlow()

    private val writerExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "zevblock-app-logger").apply { isDaemon = true }
    }
    private val writerDispatcher = writerExecutor.asCoroutineDispatcher()
    private val writerScope = CoroutineScope(SupervisorJob() + writerDispatcher)
    private val writeChannel = Channel<LogCommand>(
        capacity = WRITE_CHANNEL_CAPACITY,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )

    init {
        writerScope.launch {
            for (command in writeChannel) {
                when (command) {
                    is LogCommand.Hydrate -> handleHydrate(command.generation)
                    is LogCommand.Write -> {
                        if (command.generation == clearGeneration.get()) {
                            LogStore.append(command.entry)
                        }
                    }
                    is LogCommand.Clear -> LogStore.clearFilesOnly()
                    is LogCommand.Flush -> command.deferred.complete(Unit)
                }
            }
        }
    }

    /**
     * Idempotent initialization safe to call from Application, Activities, Services,
     * BroadcastReceivers, or tests. Hydrates the in-memory ring buffer from [LogStore].
     */
    fun init(context: Context) {
        val appContext = context.applicationContext ?: context
        if (initialized && LogStore.isInitialized()) return
        synchronized(initLock) {
            if (initialized && LogStore.isInitialized()) return
            LogStore.init(appContext)
            initialized = true
            writeChannel.trySend(LogCommand.Hydrate(clearGeneration.get()))
        }
    }

    fun v(category: LogCategory, tag: String, message: String, throwable: Throwable? = null) =
        log(LogLevel.VERBOSE, category, tag, message, throwable)

    fun d(category: LogCategory, tag: String, message: String, throwable: Throwable? = null) =
        log(LogLevel.DEBUG, category, tag, message, throwable)

    fun i(category: LogCategory, tag: String, message: String, throwable: Throwable? = null) =
        log(LogLevel.INFO, category, tag, message, throwable)

    fun w(category: LogCategory, tag: String, message: String, throwable: Throwable? = null) =
        log(LogLevel.WARN, category, tag, message, throwable)

    fun e(category: LogCategory, tag: String, message: String, throwable: Throwable? = null) =
        log(LogLevel.ERROR, category, tag, message, throwable)

    fun log(
        level: LogLevel,
        category: LogCategory,
        tag: String,
        message: String,
        throwable: Throwable? = null
    ) {
        val cleanTag = sanitizeTag(tag)
        val cleanMessage = sanitize(message)
        val cleanThrowable = throwable?.let { sanitize(formatThrowable(it)) }

        if (BuildConfig.DEBUG || level.ordinal >= LogLevel.WARN.ordinal) {
            forwardToAndroidLog(level, category, cleanTag, cleanMessage, cleanThrowable)
        }

        val entry = LogEntry(
            id = idGenerator.incrementAndGet(),
            timestampMs = System.currentTimeMillis(),
            level = level,
            category = category,
            tag = cleanTag,
            message = cleanMessage,
            throwable = cleanThrowable
        )

        val generation = clearGeneration.get()
        synchronized(bufferLock) {
            ringBuffer.addLast(entry)
            while (ringBuffer.size > MAX_MEMORY_ENTRIES) {
                ringBuffer.removeFirst()
            }
            _logs.value = ringBuffer.toList()
        }

        writeChannel.trySend(LogCommand.Write(entry, generation))
    }

    /**
     * Clears both the in-memory ring buffer and persisted [LogStore] files.
     */
    fun clear() {
        clearGeneration.incrementAndGet()
        synchronized(bufferLock) {
            ringBuffer.clear()
            _logs.value = emptyList()
        }
        LogStore.clearFilesOnly()
        writeChannel.trySend(LogCommand.Clear)
    }

    /**
     * Blocks until all currently queued log writes/hydration operations finish,
     * returning `true` if flushed within [timeoutMs].
     */
    fun flush(timeoutMs: Long = 3_000L): Boolean {
        val deferred = CompletableDeferred<Unit>()
        if (writeChannel.trySend(LogCommand.Flush(deferred)).isFailure) {
            return false
        }
        return try {
            runBlocking {
                withTimeout(timeoutMs) {
                    deferred.await()
                }
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    suspend fun flushAsync() {
        val deferred = CompletableDeferred<Unit>()
        writeChannel.send(LogCommand.Flush(deferred))
        deferred.await()
    }

    /**
     * Filters [entries] by minimum [minLevel], optional [category] / [categories], and text [query]
     * across message, tag, category label, and throwable stack trace.
     */
    fun filterLogs(
        entries: List<LogEntry>,
        minLevel: LogLevel? = null,
        category: LogCategory? = null,
        categories: Set<LogCategory>? = null,
        query: String = ""
    ): List<LogEntry> {
        val trimmedQuery = query.trim()
        return entries.filter { entry ->
            if (minLevel != null && !entry.level.isAtLeast(minLevel)) return@filter false
            if (category != null && entry.category != category) return@filter false
            if (!categories.isNullOrEmpty() && entry.category !in categories) return@filter false
            if (trimmedQuery.isNotEmpty()) {
                val matchesMessage = entry.message.contains(trimmedQuery, ignoreCase = true)
                val matchesTag = entry.tag.contains(trimmedQuery, ignoreCase = true)
                val matchesCategory = entry.category.label.contains(trimmedQuery, ignoreCase = true)
                val matchesThrowable = entry.throwable?.contains(trimmedQuery, ignoreCase = true) == true
                if (!matchesMessage && !matchesTag && !matchesCategory && !matchesThrowable) {
                    return@filter false
                }
            }
            true
        }
    }

    /**
     * Formats [entries] into plain text suitable for copying to the clipboard.
     */
    fun formatLogsForClipboard(entries: List<LogEntry>): String {
        if (entries.isEmpty()) return ""
        return entries.joinToString(separator = "\n") { it.toDisplayLine() }
    }

    /**
     * Privacy redactor ensuring raw URLs, otpauth URIs, sensitive query/key-value secrets,
     * and 6-digit OTP codes are never persisted or displayed.
     */
    fun sanitize(input: String): String {
        if (input.isEmpty()) return input
        var result = input
        result = OTPAUTH_REGEX.replace(result, "[REDACTED_OTPAUTH]")
        result = HTTP_URL_REGEX.replace(result, "[REDACTED_URL]")
        result = WWW_URL_REGEX.replace(result, "[REDACTED_URL]")
        result = SENSITIVE_QUERY_PARAM_REGEX.replace(result) { match ->
            "${match.groupValues[1]}[REDACTED]"
        }
        result = SENSITIVE_KV_REGEX.replace(result) { match ->
            "${match.groupValues[1]}=[REDACTED]"
        }
        result = OTP_SIX_DIGIT_REGEX.replace(result, "[REDACTED_OTP]")
        return result
    }

    internal fun sanitizeTag(tag: String): String {
        val cleaned = sanitize(tag)
            .replace('\n', ' ')
            .replace('\r', ' ')
            .trim()
            .take(MAX_TAG_LENGTH)
        return cleaned.ifEmpty { "System" }
    }

    internal fun resetForTesting(clearDisk: Boolean = true) {
        clearGeneration.incrementAndGet()
        synchronized(initLock) {
            initialized = false
        }
        synchronized(bufferLock) {
            ringBuffer.clear()
            _logs.value = emptyList()
        }
        if (clearDisk) {
            LogStore.clearFilesOnly()
            LogStore.resetLimitsForTesting()
        }
        idGenerator.set(System.currentTimeMillis() * 1000L)
        flush(1_000L)
    }

    private fun handleHydrate(generation: Long) {
        if (generation != clearGeneration.get()) return
        val persisted = LogStore.loadRecentEntries(MAX_MEMORY_ENTRIES)
        val persistedIds = persisted.mapTo(HashSet(persisted.size)) { it.id }

        val preInitToPersist: List<LogEntry>
        synchronized(bufferLock) {
            if (generation != clearGeneration.get()) return
            val inMemory = ringBuffer.toList()
            preInitToPersist = inMemory.filter { it.id !in persistedIds }

            val merged = LinkedHashMap<Long, LogEntry>(persisted.size + inMemory.size)
            for (entry in persisted) {
                merged[entry.id] = entry
            }
            for (entry in inMemory) {
                merged[entry.id] = entry
            }
            val sorted = merged.values
                .sortedWith(compareBy<LogEntry> { it.timestampMs }.thenBy { it.id })
                .takeLast(MAX_MEMORY_ENTRIES)

            ringBuffer.clear()
            for (entry in sorted) {
                ringBuffer.addLast(entry)
            }
            _logs.value = ringBuffer.toList()

            val maxId = sorted.maxOfOrNull { it.id } ?: 0L
            advanceMinId(maxId)
        }

        for (entry in preInitToPersist) {
            if (generation != clearGeneration.get()) break
            LogStore.append(entry)
        }
    }

    private fun advanceMinId(minValue: Long) {
        while (true) {
            val current = idGenerator.get()
            if (current >= minValue) return
            if (idGenerator.compareAndSet(current, minValue)) return
        }
    }

    private fun formatThrowable(throwable: Throwable): String {
        return try {
            val sw = StringWriter()
            throwable.printStackTrace(PrintWriter(sw))
            sw.toString()
                .lineSequence()
                .take(MAX_THROWABLE_LINES)
                .joinToString("\n")
                .take(MAX_THROWABLE_CHARS)
        } catch (_: Exception) {
            throwable.toString().take(MAX_THROWABLE_CHARS)
        }
    }

    private fun forwardToAndroidLog(
        level: LogLevel,
        category: LogCategory,
        tag: String,
        message: String,
        cleanThrowable: String?
    ) {
        val logTag = "ZevBlock/${category.name}/$tag".take(64)
        val body = if (cleanThrowable.isNullOrBlank()) {
            message
        } else {
            "$message\n$cleanThrowable"
        }
        try {
            when (level) {
                LogLevel.VERBOSE -> Log.v(logTag, body)
                LogLevel.DEBUG -> Log.d(logTag, body)
                LogLevel.INFO -> Log.i(logTag, body)
                LogLevel.WARN -> Log.w(logTag, body)
                LogLevel.ERROR -> Log.e(logTag, body)
            }
        } catch (_: Throwable) {
            // Safe when running outside Robolectric / Android runtime.
        }
    }
}
