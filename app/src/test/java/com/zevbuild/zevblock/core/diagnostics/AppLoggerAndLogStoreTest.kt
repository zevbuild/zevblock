package com.zevbuild.zevblock.core.diagnostics

import android.content.Context
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import com.zevbuild.zevblock.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AppLoggerAndLogStoreTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        AppLogger.resetForTesting(clearDisk = true)
        CrashGuardManager.resetForTesting(clearContext = true)
        File(context.filesDir, LogStore.LOG_DIRECTORY_NAME).deleteRecursively()
        context.cacheDir.listFiles { _, name ->
            name.startsWith("zevblock-logs-") && name.endsWith(".log")
        }?.forEach { it.delete() }
    }

    @After
    fun tearDown() {
        AppLogger.resetForTesting(clearDisk = true)
        CrashGuardManager.resetForTesting(clearContext = true)
    }

    @Test
    fun ringBuffer_capsAt400EntriesAndPreservesMostRecentOrder() {
        AppLogger.init(context)
        AppLogger.flush()

        for (i in 1..450) {
            AppLogger.i(LogCategory.VPN, "RingTest", "Event #$i")
        }

        val current = AppLogger.logs.value
        assertEquals(AppLogger.MAX_MEMORY_ENTRIES, current.size)
        assertEquals("Event #51", current.first().message)
        assertEquals("Event #450", current.last().message)
    }

    @Test
    fun filteringHelpers_filterByLevelCategoryAndQuery() {
        val sample = listOf(
            LogEntry(1L, 1000L, LogLevel.VERBOSE, LogCategory.DNS, "DnsParser", "Parsed DNS header"),
            LogEntry(2L, 2000L, LogLevel.INFO, LogCategory.VPN, "VpnService", "TUN interface started"),
            LogEntry(3L, 3000L, LogLevel.WARN, LogCategory.SECURITY, "TamperLock", "Cooldown mismatch"),
            LogEntry(
                id = 4L,
                timestampMs = 4000L,
                level = LogLevel.ERROR,
                category = LogCategory.UPDATER,
                tag = "Updater",
                message = "Download verification failed",
                throwable = "java.lang.IllegalStateException: Bad checksum"
            )
        )

        val warnPlus = AppLogger.filterLogs(sample, minLevel = LogLevel.WARN)
        assertEquals(listOf(3L, 4L), warnPlus.map { it.id })

        val errorOnly = AppLogger.filterLogs(sample, minLevel = LogLevel.ERROR)
        assertEquals(listOf(4L), errorOnly.map { it.id })

        val vpnOnly = AppLogger.filterLogs(sample, category = LogCategory.VPN)
        assertEquals(listOf(2L), vpnOnly.map { it.id })

        val multiCategory = AppLogger.filterLogs(
            sample,
            categories = setOf(LogCategory.DNS, LogCategory.SECURITY)
        )
        assertEquals(listOf(1L, 3L), multiCategory.map { it.id })

        val queryByThrowable = AppLogger.filterLogs(sample, query = "checksum")
        assertEquals(listOf(4L), queryByThrowable.map { it.id })

        val queryByTag = AppLogger.filterLogs(sample, query = "TamperLock")
        assertEquals(listOf(3L), queryByTag.map { it.id })

        val clipboardText = AppLogger.formatLogsForClipboard(warnPlus)
        assertTrue(clipboardText.contains("[W/Security]"))
        assertTrue(clipboardText.contains("Bad checksum"))
    }

    @Test
    fun privacyRedaction_stripsUrlsOtpauthSecretsAndSixDigitOtps() {
        AppLogger.init(context)
        AppLogger.flush()

        AppLogger.w(
            LogCategory.ACCESSIBILITY,
            "Scraper",
            "Blocked https://secret-adult.example.com/watch?q=private+search and http://192.168.1.5/test"
        )
        AppLogger.e(
            LogCategory.SECURITY,
            "Partner",
            "Failed otpauth://totp/ZevBlock:Partner?secret=JBSWY3DPEHPK3PXP&issuer=ZevBlock code=482910 secret=MYSECRET123",
            IllegalArgumentException("Leak https://leak.example.org/abc otp 918273")
        )
        AppLogger.i(
            LogCategory.DNS,
            "SafeSearch",
            "Forwarded query to upstream 1.1.1.3 in 14ms"
        )
        AppLogger.flush()

        val logs = AppLogger.logs.value
        assertEquals(3, logs.size)

        val a11yMsg = logs[0].message
        assertFalse(a11yMsg.contains("secret-adult.example.com"))
        assertFalse(a11yMsg.contains("private+search"))
        assertFalse(a11yMsg.contains("192.168.1.5"))
        assertTrue(a11yMsg.contains("[REDACTED_URL]"))

        val secMsg = logs[1].message
        val secTrace = logs[1].throwable ?: ""
        assertFalse(secMsg.contains("otpauth://"))
        assertFalse(secMsg.contains("JBSWY3DPEHPK3PXP"))
        assertFalse(secMsg.contains("482910"))
        assertFalse(secMsg.contains("MYSECRET123"))
        assertTrue(secMsg.contains("[REDACTED_OTPAUTH]"))
        assertTrue(secMsg.contains("[REDACTED_OTP]"))
        assertFalse(secTrace.contains("leak.example.org"))
        assertFalse(secTrace.contains("918273"))
        assertTrue(secTrace.contains("[REDACTED_URL]"))
        assertTrue(secTrace.contains("[REDACTED_OTP]"))

        // Ensure legitimate DNS upstream IP and latency are preserved
        assertTrue(logs[2].message.contains("1.1.1.3"))
        assertTrue(logs[2].message.contains("14ms"))

        // Verify persisted JSONL on disk also contains zero sensitive strings
        val rawDisk = LogStore.getActiveLogFile()!!.readText()
        assertFalse(rawDisk.contains("secret-adult.example.com"))
        assertFalse(rawDisk.contains("JBSWY3DPEHPK3PXP"))
        assertFalse(rawDisk.contains("482910"))
        assertFalse(rawDisk.contains("leak.example.org"))
    }

    @Test
    fun persistence_hydratesRingBufferOnReinitAndClearWipesBothDiskAndMemory() {
        AppLogger.init(context)
        AppLogger.flush()
        AppLogger.i(LogCategory.VPN, "Boot", "VPN restored after boot")
        AppLogger.e(LogCategory.SYSTEM, "CrashGuard", "Simulated error", RuntimeException("boom"))
        assertTrue(AppLogger.flush())

        val activeFile = LogStore.getActiveLogFile()
        assertNotNull(activeFile)
        assertTrue(activeFile!!.exists())

        // Simulate fresh process restart: clear in-memory state only and re-init from disk
        AppLogger.resetForTesting(clearDisk = false)
        assertTrue(AppLogger.logs.value.isEmpty())

        AppLogger.init(context)
        assertTrue(AppLogger.flush())

        val hydrated = AppLogger.logs.value
        assertEquals(2, hydrated.size)
        assertEquals("VPN restored after boot", hydrated[0].message)
        assertEquals(LogLevel.ERROR, hydrated[1].level)
        assertTrue(hydrated[1].throwable!!.contains("boom"))

        LogStore.clear()
        assertTrue(AppLogger.logs.value.isEmpty())
        assertFalse(LogStore.getActiveLogFile()!!.exists())
        assertFalse(LogStore.getRotatedLogFile()!!.exists())
    }

    @Test
    fun logStore_rotatesOnSizeLimitAndMaxEntriesLimit() {
        val tempDir = File(context.filesDir, "logs_rotation_test").apply {
            deleteRecursively()
            mkdirs()
        }

        // 1. Entry-count rotation (2,000 entries max per file)
        LogStore.initWithDirectoryForTesting(
            directory = tempDir,
            maxBytes = LogStore.MAX_FILE_SIZE_BYTES,
            maxEntries = LogStore.MAX_ENTRIES_PER_FILE
        )
        for (i in 1..2050) {
            LogStore.append(
                LogEntry(
                    id = i.toLong(),
                    timestampMs = 10_000L + i,
                    level = LogLevel.INFO,
                    category = LogCategory.DNS,
                    tag = "Dns",
                    message = "Entry $i"
                )
            )
        }

        val activeFile = LogStore.getActiveLogFile()!!
        val rotatedFile = LogStore.getRotatedLogFile()!!
        assertTrue(activeFile.exists())
        assertTrue(rotatedFile.exists())
        assertEquals(50, activeFile.readLines().count { it.isNotBlank() })
        assertEquals(2000, rotatedFile.readLines().count { it.isNotBlank() })

        val loaded = LogStore.loadRecentEntries(maxEntries = 400)
        assertEquals(400, loaded.size)
        assertEquals("Entry 1651", loaded.first().message)
        assertEquals("Entry 2050", loaded.last().message)

        // 2. Size-based rotation (> 512 KB active file)
        LogStore.clearFilesOnly()
        val largeMsg = "X".repeat(600)
        var written = 0
        while (written < 1000 && !LogStore.getRotatedLogFile()!!.exists()) {
            written++
            LogStore.append(
                LogEntry(
                    id = 50_000L + written,
                    timestampMs = 20_000L + written,
                    level = LogLevel.DEBUG,
                    category = LogCategory.VPN,
                    tag = "SizeTest",
                    message = "$written-$largeMsg"
                )
            )
        }
        assertTrue("Expected rotation before 1000 large entries (512KB cap)", LogStore.getRotatedLogFile()!!.exists())
        assertTrue(LogStore.getRotatedLogFile()!!.length() <= LogStore.MAX_FILE_SIZE_BYTES)
        assertTrue(LogStore.getActiveLogFile()!!.length() <= LogStore.MAX_FILE_SIZE_BYTES)

        tempDir.deleteRecursively()
    }

    @Test
    fun exportLogs_writesTimestampedFileToCacheDirWithDeviceAndAppHeader() {
        AppLogger.init(context)
        AppLogger.flush()
        AppLogger.i(LogCategory.UPDATER, "UpdateCheck", "Checked release manifest")
        AppLogger.w(LogCategory.RULES, "CustomRules", "Blocked count threshold check")
        AppLogger.flush()

        val exported = LogStore.exportLogs(context)
        assertTrue(exported.exists())
        assertEquals(context.cacheDir.absolutePath, exported.parentFile?.absolutePath)
        assertTrue(exported.name.startsWith("zevblock-logs-"))
        assertTrue(exported.name.endsWith(".log"))

        val content = exported.readText()
        assertTrue(content.contains(BuildConfig.VERSION_NAME))
        assertTrue(content.contains("versionCode=${BuildConfig.VERSION_CODE}"))
        assertTrue(content.contains("SDK ${Build.VERSION.SDK_INT}"))
        assertTrue(content.contains("Checked release manifest"))
        assertTrue(content.contains("Blocked count threshold check"))
    }

    @Test
    fun concurrentLogging_remainsThreadSafeAcrossMultipleThreads() = runBlocking {
        AppLogger.init(context)
        AppLogger.flush()

        val jobs = (1..8).map { worker ->
            async(Dispatchers.Default) {
                for (j in 1..25) {
                    AppLogger.d(LogCategory.SYSTEM, "Worker$worker", "Msg $worker-$j")
                }
            }
        }
        jobs.awaitAll()
        assertTrue(AppLogger.flush())

        assertEquals(200, AppLogger.logs.value.size)
        assertEquals(200, LogStore.loadRecentEntries(400).size)
    }

    @Test
    fun crashGuardManager_lazyInitContextAndFatalThreadTerminationFlagging() {
        // Boot/service path without MainActivity calling install()
        CrashGuardManager.initContext(context)
        CrashGuardManager.recordServiceRecovery("BootCompletedReceiver", "Restored VPN on boot")

        // Give async persistence a brief moment, then trigger synchronous uncaught background thread error
        val workerThread = Thread("vpn-packet-loop")
        CrashGuardManager.handleUncaughtExceptionForTesting(
            thread = workerThread,
            throwable = IllegalStateException("Unexpected TUN closure at https://example.com/secret otp 123456")
        )

        val logs = CrashGuardManager.diagnosticLogs.value
        assertTrue(logs.size >= 2)
        val fatalEntry = logs.first()
        assertFalse("Dead thread must NOT be marked autoRecovered=true", fatalEntry.autoRecovered)
        assertTrue(fatalEntry.summary.contains("FATAL THREAD TERMINATION"))
        assertTrue(fatalEntry.summary.contains("vpn-packet-loop"))
        assertFalse(fatalEntry.summary.contains("example.com"))
        assertFalse(fatalEntry.summary.contains("123456"))

        // Auto-recovery count must only count actual recoveries, not fatal thread deaths
        assertEquals(1, CrashGuardManager.autoRecoveryCount.value)

        // Verify initContext(context) wired SharedPreferences so handleUncaughtException persisted synchronously
        val prefs = context.getSharedPreferences("zevblock_crash_guard_prefs", Context.MODE_PRIVATE)
        val persistedJson = prefs.getString("diagnostic_logs_json", null)
        assertNotNull(persistedJson)
        assertTrue(persistedJson!!.contains("FATAL THREAD TERMINATION"))
        assertFalse(persistedJson.contains("example.com"))
        assertFalse(persistedJson.contains("123456"))

        // Verify CrashGuardManager also logged to AppLogger
        AppLogger.flush()
        val appLogs = AppLogger.logs.value
        assertTrue(appLogs.any { it.category == LogCategory.SYSTEM && it.level == LogLevel.ERROR })
        assertTrue(appLogs.any { it.category == LogCategory.SYSTEM && it.level == LogLevel.WARN })
    }
}
