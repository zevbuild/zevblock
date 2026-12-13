package com.zevbuild.zevblock

import android.app.Application
import android.content.Context
import android.os.Environment
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.test.core.app.ApplicationProvider
import com.zevbuild.zevblock.core.admin.DeviceOwnerStatus
import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import com.zevbuild.zevblock.core.security.TamperLockManager
import com.zevbuild.zevblock.core.stats.ProtectionStatsManager
import com.zevbuild.zevblock.core.updater.AppUpdateManager
import com.zevbuild.zevblock.core.updater.UpdateStatus
import com.zevbuild.zevblock.ui.screens.SettingsScreen
import com.zevbuild.zevblock.ui.theme.ZevBlockTheme
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.MessageDigest

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class StatsAndUpdaterEnhancementTest {

    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var app: Application
    private lateinit var context: Context

    @Before
    fun setUp() {
        app = ApplicationProvider.getApplicationContext()
        context = app
        context.getSharedPreferences(ZevBlockPreferences.PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .clear()
            .commit()
        context.getSharedPreferences("zevblock_protection_stats_prefs", Context.MODE_PRIVATE)
            .edit()
            .clear()
            .commit()
        cleanDownloadedApks()
        AppUpdateManager.resetForTest(context)
    }

    @After
    fun tearDown() {
        AppUpdateManager.resetForTest(context)
        cleanDownloadedApks()
    }

    private fun cleanDownloadedApks() {
        context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
            ?.listFiles()
            ?.filter { it.name.startsWith("ZevBlock-") && it.name.endsWith(".apk") }
            ?.forEach { it.delete() }
    }

    private fun defaultDeviceOwnerStatus() = DeviceOwnerStatus(
        isDeviceOwner = false,
        isProfileOwner = false,
        isAdminActive = false,
        isUninstallBlocked = false,
        isSafeModeBlocked = false,
        isPrivateDnsBlocked = false,
        alwaysOnVpnPackage = null,
        adbCommand = "",
        shizukuCommand = ""
    )

    private fun sha256Of(bytes: ByteArray): String {
        return MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }
    }

    // =========================================================================
    // 1. OTA SHA-256 & Signing Certificate Verification
    // =========================================================================

    @Test
    fun verifyDownloadedApk_sha256Pass_succeedsAndKeepsFile() {
        val payload = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x11, 0x22, 0x33)
        val expectedHash = sha256Of(payload)
        val apkFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "ZevBlock-v2099.0.0.apk").apply {
            writeBytes(payload)
        }

        val ok = AppUpdateManager.verifyDownloadedApk(context, apkFile, expectedHash)
        assertTrue(ok)
        assertTrue(apkFile.exists())
        assertFalse(AppUpdateManager.updateStatus.value is UpdateStatus.Error)
    }

    @Test
    fun verifyDownloadedApk_sha256Mismatch_deletesFileAndSetsError() {
        val payload = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x44, 0x55)
        val wrongHash = "0".repeat(64)
        val apkFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "ZevBlock-v2099.0.0.apk").apply {
            writeBytes(payload)
        }

        val ok = AppUpdateManager.verifyDownloadedApk(context, apkFile, wrongHash)
        assertFalse(ok)
        assertFalse(apkFile.exists())
        val status = AppUpdateManager.updateStatus.value
        assertTrue(status is UpdateStatus.Error)
        assertTrue((status as UpdateStatus.Error).message.contains("SHA-256", ignoreCase = true))
    }

    @Test
    fun checkForUpdate_parsesExpectedSha256FromReleaseBody() = runBlocking {
        val expectedHash = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        ZevBlockPreferences.setAutoUpdateDownloadEnabled(context, false)
        AppUpdateManager.httpFetchOverride = {
            Pair(
                200,
                """
                {
                  "tag_name": "v2099.9.9",
                  "name": "ZevBlock v2099.9.9",
                  "body": "Security release\nSHA-256: $expectedHash",
                  "published_at": "2026-12-13T12:00:00Z",
                  "assets": [
                    {
                      "name": "ZevBlock-v2099.9.9.apk",
                      "browser_download_url": "https://github.com/zevbuild/zevblock/releases/download/v2099.9.9/ZevBlock-v2099.9.9.apk",
                      "size": 1024
                    }
                  ]
                }
                """.trimIndent()
            )
        }

        val status = AppUpdateManager.checkForUpdate(context)
        assertTrue(status is UpdateStatus.UpdateAvailable)
        val release = (status as UpdateStatus.UpdateAvailable).release
        assertEquals(expectedHash, release.expectedSha256)
    }

    @Test
    fun verifyDownloadedApk_signatureMismatch_deletesFileAndSetsError() {
        val payload = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x01, 0x02)
        val apkFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "ZevBlock-v2099.0.0.apk").apply {
            writeBytes(payload)
        }
        AppUpdateManager.apkSignatureVerifierOverride = { _, _ -> false }

        AppUpdateManager.installApk(context, apkFile)
        assertFalse(apkFile.exists())
        val status = AppUpdateManager.updateStatus.value
        assertTrue(status is UpdateStatus.Error)
        assertTrue((status as UpdateStatus.Error).message.contains("certificate", ignoreCase = true))
    }

    // =========================================================================
    // 2. ProtectionStatsManager 7-Day Category Summary
    // =========================================================================

    @Test
    fun protectionStatsManager_get7DaySummary_aggregatesAllCategories() {
        val lockManager = TamperLockManager(context)
        val statsManager = ProtectionStatsManager(context, lockManager)

        statsManager.recordDnsQuery(isBlocked = true, isSafeSearch = false)
        statsManager.recordDnsQuery(isBlocked = true, isSafeSearch = true)
        statsManager.flushDnsCounters()
        statsManager.recordScreenBlock()
        statsManager.recordIncognitoBlock()
        statsManager.recordChatWarning()
        statsManager.recordSettingsTamper()

        val summary = statsManager.get7DaySummary()
        assertEquals(2, summary.dnsBlocked)
        assertEquals(1, summary.screenBlocked)
        assertEquals(1, summary.incognitoBlocked)
        assertEquals(1, summary.chatWarnings)
        assertEquals(1, summary.settingsBlocked)
        assertEquals(6, summary.totalBlocks)
    }

    // =========================================================================
    // 3. SettingsScreen Encrypted DNS-over-HTTPS (DoH) Switch
    // =========================================================================

    @Test
    fun settingsScreen_dohSwitch_unpairedTogglesDirectly() {
        val prefs = ZevBlockPreferences(context)
        val lockManager = TamperLockManager(context)
        val statsManager = ProtectionStatsManager(context, lockManager)

        composeRule.setContent {
            ZevBlockTheme {
                SettingsScreen(
                    prefs = prefs,
                    tamperLockManager = lockManager,
                    statsManager = statsManager,
                    deviceOwnerStatus = defaultDeviceOwnerStatus(),
                    isVpnRunning = true,
                    isAccessibilityActive = true,
                    isBatteryExempt = true,
                    hasNotificationPermission = true,
                    hasPartnerConfigured = false,
                    onOpenGuidedSetup = {},
                    onTestOverlay = {},
                    onViewPurposeMission = {},
                    onStartTestCooldown = {}
                )
            }
        }

        composeRule.onNodeWithTag("settings_lazy_column").performScrollToIndex(1)
        composeRule.onNodeWithTag("settings_doh_switch")
            .performScrollTo()
            .assertIsDisplayed()
            .assertIsOn()
            .performClick()
        composeRule.waitForIdle()

        assertFalse(prefs.dohEnabled.value)
    }

    @Test
    fun settingsScreen_dohSwitch_pairedRequiresPartnerToDisable() {
        val prefs = ZevBlockPreferences(context)
        val lockManager = TamperLockManager(context)
        val statsManager = ProtectionStatsManager(context, lockManager)

        composeRule.setContent {
            ZevBlockTheme {
                SettingsScreen(
                    prefs = prefs,
                    tamperLockManager = lockManager,
                    statsManager = statsManager,
                    deviceOwnerStatus = defaultDeviceOwnerStatus(),
                    isVpnRunning = true,
                    isAccessibilityActive = true,
                    isBatteryExempt = true,
                    hasNotificationPermission = true,
                    hasPartnerConfigured = true,
                    onOpenGuidedSetup = {},
                    onTestOverlay = {},
                    onViewPurposeMission = {},
                    onStartTestCooldown = {}
                )
            }
        }

        composeRule.onNodeWithTag("settings_lazy_column").performScrollToIndex(1)
        composeRule.onNodeWithTag("settings_doh_switch")
            .performScrollTo()
            .assertIsOn()
            .performClick()
        composeRule.waitForIdle()

        // Disabling DoH while paired must prompt Partner Confirmation and leave DoH enabled
        composeRule.onNodeWithText("Partner Confirmation").assertIsDisplayed()
        assertTrue(prefs.dohEnabled.value)
    }
}
