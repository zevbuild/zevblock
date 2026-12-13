package com.zevbuild.zevblock.core.diagnostics

import android.content.Context
import android.os.Build
import android.os.Looper
import com.zevbuild.zevblock.BuildConfig
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Persistent rotating JSONL log store for ZevBlock on-device diagnostics.
 *
 * - Stores JSON Lines in `context.filesDir/logs/zevblock.log` (active) and `zevblock.log.1` (previous).
 * - Rotates when active file exceeds 512 KB or 2,000 entries (1 MB max across 2 files).
 * - Exports sanitized human-readable `.log` files to `context.cacheDir` for FileProvider sharing.
 */
object LogStore {

    const val LOG_DIRECTORY_NAME = "logs"
    const val ACTIVE_FILE_NAME = "zevblock.log"
    const val ROTATED_FILE_NAME = "zevblock.log.1"
    const val MAX_FILE_SIZE_BYTES = 512L * 1024L
    const val MAX_ENTRIES_PER_FILE = 2_000
    private const val EXPORT_FILE_PREFIX = "zevblock-logs-"
    private const val EXPORT_FILE_SUFFIX = ".log"
    private const val MAX_CACHED_EXPORTS = 5

    private val ioLock = Any()

    @Volatile
    private var logDir: File? = null

    @Volatile
    private var maxFileSizeBytes: Long = MAX_FILE_SIZE_BYTES

    @Volatile
    private var maxEntriesPerFile: Int = MAX_ENTRIES_PER_FILE

    private var activeEntryCount: Int = -1

    /**
     * Initializes the storage directory under `context.filesDir/logs/`.
     * Safe to call multiple times from Application, Services, Receivers, or tests.
     */
    fun init(context: Context) {
        val appContext = context.applicationContext ?: context
        val targetDir = File(appContext.filesDir, LOG_DIRECTORY_NAME)
        synchronized(ioLock) {
            if (logDir?.absolutePath != targetDir.absolutePath) {
                logDir = targetDir
                activeEntryCount = -1
            }
            if (!targetDir.exists()) {
                targetDir.mkdirs()
            }
        }
    }

    internal fun initWithDirectoryForTesting(
        directory: File,
        maxBytes: Long = MAX_FILE_SIZE_BYTES,
        maxEntries: Int = MAX_ENTRIES_PER_FILE
    ) {
        synchronized(ioLock) {
            logDir = directory
            maxFileSizeBytes = maxBytes.coerceAtLeast(1L)
            maxEntriesPerFile = maxEntries.coerceAtLeast(1)
            activeEntryCount = -1
            if (!directory.exists()) {
                directory.mkdirs()
            }
        }
    }

    internal fun resetLimitsForTesting() {
        synchronized(ioLock) {
            maxFileSizeBytes = MAX_FILE_SIZE_BYTES
            maxEntriesPerFile = MAX_ENTRIES_PER_FILE
            activeEntryCount = -1
            logDir = null
        }
    }

    internal fun isInitialized(): Boolean = logDir != null

    internal fun getActiveLogFile(): File? = logDir?.let { File(it, ACTIVE_FILE_NAME) }

    internal fun getRotatedLogFile(): File? = logDir?.let { File(it, ROTATED_FILE_NAME) }

    /**
     * Appends a single [LogEntry] to `zevblock.log`, rotating to `zevblock.log.1` when size or entry
     * thresholds are reached. Applies privacy sanitization before writing to disk.
     */
    fun append(entry: LogEntry) {
        synchronized(ioLock) {
            val dir = logDir ?: return
            try {
                if (!dir.exists()) {
                    dir.mkdirs()
                }
                val activeFile = File(dir, ACTIVE_FILE_NAME)
                if (activeEntryCount < 0) {
                    activeEntryCount = countNonBlankLines(activeFile)
                }

                val sanitizedEntry = entry.copy(
                    tag = AppLogger.sanitizeTag(entry.tag),
                    message = AppLogger.sanitize(entry.message),
                    throwable = entry.throwable?.let { AppLogger.sanitize(it) }
                )

                val line = serializeEntry(sanitizedEntry) + "\n"
                val lineBytes = line.toByteArray(Charsets.UTF_8)
                val currentLength = if (activeFile.exists()) activeFile.length() else 0L

                val exceedsSize = currentLength > 0L && (currentLength + lineBytes.size) > maxFileSizeBytes
                val exceedsEntries = activeEntryCount >= maxEntriesPerFile && currentLength > 0L
                if (exceedsSize || exceedsEntries) {
                    rotateFilesLocked(dir)
                }

                FileOutputStream(activeFile, true).use { fos ->
                    fos.write(lineBytes)
                    fos.flush()
                }
                activeEntryCount++
            } catch (_: Exception) {
                // Storage failure must never crash app or VPN/Accessibility loops.
            }
        }
    }

    /**
     * Loads up to [maxEntries] most recent entries in chronological order (oldest -> newest)
     * across `zevblock.log.1` and `zevblock.log`.
     */
    fun loadRecentEntries(maxEntries: Int = AppLogger.MAX_MEMORY_ENTRIES): List<LogEntry> {
        if (maxEntries <= 0) return emptyList()
        synchronized(ioLock) {
            val dir = logDir ?: return emptyList()
            val activeFile = File(dir, ACTIVE_FILE_NAME)
            val rotatedFile = File(dir, ROTATED_FILE_NAME)

            val activeEntries = readEntriesFromFile(activeFile)
            if (activeEntryCount < 0) {
                activeEntryCount = activeEntries.size
            }

            if (activeEntries.size >= maxEntries) {
                return activeEntries.takeLast(maxEntries)
            }

            val neededFromRotated = maxEntries - activeEntries.size
            val rotatedEntries = readEntriesFromFile(rotatedFile).takeLast(neededFromRotated)
            return rotatedEntries + activeEntries
        }
    }

    /**
     * Wipes both persisted log files (`zevblock.log` and `zevblock.log.1`) and clears
     * the in-memory [AppLogger] ring buffer cleanly.
     */
    fun clear() {
        AppLogger.clear()
    }

    internal fun clearFilesOnly() {
        synchronized(ioLock) {
            val dir = logDir ?: return
            try {
                File(dir, ACTIVE_FILE_NAME).delete()
                File(dir, ROTATED_FILE_NAME).delete()
            } catch (_: Exception) {
            } finally {
                activeEntryCount = 0
            }
        }
    }

    /**
     * Exports persisted and in-memory diagnostic logs to a timestamped `.log` file inside
     * `context.cacheDir` (matching `res/xml/file_paths.xml` `internal_cache`), prepending
     * app and device metadata for sharing via `FileProvider` + `Intent.ACTION_SEND`.
     */
    fun exportLogs(context: Context): File {
        val appContext = context.applicationContext ?: context
        if (logDir == null) {
            init(appContext)
        }

        val isMainThread = try {
            Looper.myLooper() == Looper.getMainLooper()
        } catch (_: Exception) {
            false
        }
        if (!isMainThread) {
            AppLogger.flush(500L)
        }

        val diskEntries = loadRecentEntries(MAX_ENTRIES_PER_FILE * 2)
        val memoryEntries = AppLogger.logs.value
        val combined = LinkedHashMap<Long, LogEntry>(diskEntries.size + memoryEntries.size)
        for (entry in diskEntries) {
            combined[entry.id] = entry
        }
        for (entry in memoryEntries) {
            combined[entry.id] = entry
        }
        val sortedEntries = combined.values.sortedWith(compareBy<LogEntry> { it.timestampMs }.thenBy { it.id })

        val cacheDir = appContext.cacheDir
        if (!cacheDir.exists()) {
            cacheDir.mkdirs()
        }
        pruneOldExports(cacheDir)

        val now = System.currentTimeMillis()
        val fileTimestamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(now))
        val exportFile = File(cacheDir, "$EXPORT_FILE_PREFIX$fileTimestamp$EXPORT_FILE_SUFFIX")

        val exportedAtFormatted = SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z", Locale.US).format(Date(now))
        val entryDateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
        val manufacturer = Build.MANUFACTURER?.takeIf { it.isNotBlank() } ?: "Unknown"
        val model = Build.MODEL?.takeIf { it.isNotBlank() } ?: "Unknown"

        exportFile.bufferedWriter(Charsets.UTF_8).use { writer ->
            writer.appendLine("=== ZevBlock Diagnostic Log Export ===")
            writer.appendLine("App Version: ${BuildConfig.VERSION_NAME} (versionCode=${BuildConfig.VERSION_CODE})")
            writer.appendLine("Build Type: ${if (BuildConfig.DEBUG) "debug" else "release"}")
            writer.appendLine("Device: $manufacturer $model (SDK ${Build.VERSION.SDK_INT})")
            writer.appendLine("Exported At: $exportedAtFormatted")
            writer.appendLine("Entries: ${sortedEntries.size}")
            writer.appendLine("======================================")

            if (sortedEntries.isEmpty()) {
                writer.appendLine("No diagnostic logs recorded.")
            } else {
                for (entry in sortedEntries) {
                    val ts = entryDateFormat.format(Date(entry.timestampMs))
                    val cleanMsg = AppLogger.sanitize(entry.message)
                    val cleanTag = AppLogger.sanitizeTag(entry.tag)
                    writer.appendLine("$ts [${entry.level.shortTag}/${entry.category.name}] [$cleanTag] $cleanMsg")
                    val trace = entry.throwable?.let { AppLogger.sanitize(it) }
                    if (!trace.isNullOrBlank()) {
                        trace.lineSequence().forEach { traceLine ->
                            writer.appendLine("    $traceLine")
                        }
                    }
                }
            }
            writer.flush()
        }

        return exportFile
    }

    private fun rotateFilesLocked(dir: File) {
        val activeFile = File(dir, ACTIVE_FILE_NAME)
        val rotatedFile = File(dir, ROTATED_FILE_NAME)
        if (rotatedFile.exists()) {
            rotatedFile.delete()
        }
        if (activeFile.exists()) {
            if (!activeFile.renameTo(rotatedFile)) {
                activeFile.copyTo(rotatedFile, overwrite = true)
                activeFile.delete()
            }
        }
        activeEntryCount = 0
    }

    private fun countNonBlankLines(file: File): Int {
        if (!file.exists()) return 0
        return try {
            var count = 0
            file.bufferedReader(Charsets.UTF_8).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isNotBlank()) count++
                }
            }
            count
        } catch (_: Exception) {
            0
        }
    }

    private fun readEntriesFromFile(file: File): List<LogEntry> {
        if (!file.exists()) return emptyList()
        val entries = ArrayList<LogEntry>()
        try {
            file.bufferedReader(Charsets.UTF_8).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isBlank()) continue
                    parseEntry(line)?.let { entries.add(it) }
                }
            }
        } catch (_: Exception) {
        }
        return entries
    }

    internal fun serializeEntry(entry: LogEntry): String {
        return JSONObject().apply {
            put("id", entry.id)
            put("ts", entry.timestampMs)
            put("lvl", entry.level.name)
            put("cat", entry.category.name)
            put("tag", entry.tag)
            put("msg", entry.message)
            if (!entry.throwable.isNullOrBlank()) {
                put("thr", entry.throwable)
            }
        }.toString()
    }

    internal fun parseEntry(jsonLine: String): LogEntry? {
        return try {
            val obj = JSONObject(jsonLine)
            val id = obj.optLong("id", 0L)
            val ts = obj.optLong("ts", 0L)
            val levelName = obj.optString("lvl", LogLevel.INFO.name)
            val categoryName = obj.optString("cat", LogCategory.SYSTEM.name)
            val level = runCatching { LogLevel.valueOf(levelName) }.getOrDefault(LogLevel.INFO)
            val category = runCatching { LogCategory.valueOf(categoryName) }.getOrDefault(LogCategory.SYSTEM)
            val tag = AppLogger.sanitizeTag(obj.optString("tag", "System"))
            val msg = AppLogger.sanitize(obj.optString("msg", ""))
            val thr = obj.optString("thr", "").takeIf { it.isNotEmpty() }?.let { AppLogger.sanitize(it) }
            LogEntry(
                id = id,
                timestampMs = ts,
                level = level,
                category = category,
                tag = tag,
                message = msg,
                throwable = thr
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun pruneOldExports(cacheDir: File) {
        try {
            val existing = cacheDir.listFiles { _, name ->
                name.startsWith(EXPORT_FILE_PREFIX) && name.endsWith(EXPORT_FILE_SUFFIX)
            } ?: return
            if (existing.size >= MAX_CACHED_EXPORTS) {
                existing.sortBy { it.lastModified() }
                val toDelete = existing.size - MAX_CACHED_EXPORTS + 1
                for (i in 0 until toDelete) {
                    existing[i].delete()
                }
            }
        } catch (_: Exception) {
        }
    }
}
