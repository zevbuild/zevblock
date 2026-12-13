package com.zevbuild.zevblock

import android.app.Application
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Environment
import android.os.Looper
import android.provider.Settings
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToIndex
import androidx.test.core.app.ApplicationProvider
import com.zevbuild.zevblock.core.admin.DeviceOwnerStatus
import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import com.zevbuild.zevblock.core.security.TamperLockManager
import com.zevbuild.zevblock.core.stats.ProtectionStatsManager
import com.zevbuild.zevblock.core.updater.AppUpdateManager
import com.zevbuild.zevblock.core.updater.UpdateStatus
import com.zevbuild.zevblock.receiver.ShieldDeviceAdminReceiver
import com.zevbuild.zevblock.ui.screens.DashboardScreen
import com.zevbuild.zevblock.ui.screens.SettingsScreen
import com.zevbuild.zevblock.ui.theme.ZevBlockTheme
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AppUpdateManagerTest {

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
        cleanDownloadedApks()
        AppUpdateManager.resetForTest(context)
        drainStartedActivities()
    }

    @After
    fun tearDown() {
        AppUpdateManager.resetForTest(context)
        cleanDownloadedApks()
    }

    private fun drainStartedActivities() {
        val shadowApp = Shadows.shadowOf(app)
        while (shadowApp.nextStartedActivity != null) {
            // Drain queue
        }
    }

    private fun cleanDownloadedApks() {
        context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
            ?.listFiles()
            ?.filter { it.name.startsWith("ZevBlock-") && it.name.endsWith(".apk") }
            ?.forEach { it.delete() }
    }

    private fun releaseJson(
        tagName: String,
        apkName: String = "ZevBlock-$tagName.apk",
        downloadUrl: String = "https://github.com/zevbuild/zevblock/releases/download/$tagName/$apkName",
        size: Long = 0L
    ): String {
        return """
            {
              "tag_name": "$tagName",
              "name": "ZevBlock $tagName",
              "body": "Release notes for $tagName",
              "published_at": "2026-12-13T12:00:00Z",
              "assets": [
                {
                  "name": "$apkName",
                  "browser_download_url": "$downloadUrl",
                  "size": $size
                }
              ]
            }
        """.trimIndent()
    }

    private fun setStatusViaReflection(status: UpdateStatus) {
        val statusField = AppUpdateManager::class.java.getDeclaredField("_updateStatus").apply {
            isAccessible = true
        }
        @Suppress("UNCHECKED_CAST")
        val flow = statusField.get(AppUpdateManager) as MutableStateFlow<UpdateStatus>
        flow.value = status
    }

    // =========================================================================
    // 1. Cooldown Throttling & In-Flight Skip Tests
    // =========================================================================

    @Test
    fun checkForUpdateIfNeeded_throttlesWithinCooldownAndAllowsForceOrExpiry() = runBlocking {
        var nowMs = 1_000_000_000L
        var fetchCount = 0
        AppUpdateManager.clockProvider = { nowMs }
        AppUpdateManager.httpFetchOverride = {
            fetchCount++
            200 to releaseJson(tagName = "v1.0.0")
        }

        // First call executes network check
        val first = AppUpdateManager.checkForUpdateIfNeeded(context)
        assertTrue(first is UpdateStatus.UpToDate)
        assertEquals(1, fetchCount)
        assertEquals(nowMs, ZevBlockPreferences.getLastUpdateCheckMs(context))

        // Second call 10 minutes later is throttled (< 30 min cooldown)
        nowMs += 10L * 60L * 1000L
        val throttled = AppUpdateManager.checkForUpdateIfNeeded(context, force = false)
        assertTrue(throttled is UpdateStatus.UpToDate)
        assertEquals(1, fetchCount)

        // Forced check bypasses cooldown
        val forced = AppUpdateManager.checkForUpdateIfNeeded(context, force = true)
        assertTrue(forced is UpdateStatus.UpToDate)
        assertEquals(2, fetchCount)

        // Call after 31 minutes executes again
        nowMs += 31L * 60L * 1000L
        val afterExpiry = AppUpdateManager.checkForUpdateIfNeeded(context, force = false)
        assertTrue(afterExpiry is UpdateStatus.UpToDate)
        assertEquals(3, fetchCount)
    }

    @Test
    fun checkForUpdateIfNeeded_skipsWhenCheckingDownloadingOrReadyToInstall() = runBlocking {
        var fetchCount = 0
        AppUpdateManager.httpFetchOverride = {
            fetchCount++
            200 to releaseJson(tagName = "v2099.0.0")
        }

        setStatusViaReflection(UpdateStatus.Checking)
        assertTrue(AppUpdateManager.checkForUpdateIfNeeded(context, force = true) is UpdateStatus.Checking)
        assertEquals(0, fetchCount)

        setStatusViaReflection(UpdateStatus.Downloading(45))
        assertTrue(AppUpdateManager.checkForUpdateIfNeeded(context, force = true) is UpdateStatus.Downloading)
        assertEquals(0, fetchCount)

        val apkFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "ZevBlock-v2099.0.0.apk").apply {
            writeBytes(byteArrayOf(1, 2, 3, 4))
        }
        setStatusViaReflection(UpdateStatus.ReadyToInstall(apkFile))
        assertTrue(AppUpdateManager.checkForUpdateIfNeeded(context, force = true) is UpdateStatus.ReadyToInstall)
        assertEquals(0, fetchCount)
    }

    // =========================================================================
    // 2. Auto-Download Preference & Existing APK Reuse Tests
    // =========================================================================

    @Test
    fun autoUpdateDownloadEnabled_defaultsTrueAndControlsAutoDownload() = runBlocking {
        val prefs = ZevBlockPreferences(context)
        assertTrue(prefs.autoUpdateDownloadEnabled.value)
        assertTrue(ZevBlockPreferences.isAutoUpdateDownloadEnabled(context))

        AppUpdateManager.httpFetchOverride = {
            200 to releaseJson(tagName = "v2099.0.0")
        }

        // When disabled, checkForUpdate stops at UpdateAvailable without starting download
        prefs.setAutoUpdateDownloadEnabled(false)
        assertFalse(prefs.autoUpdateDownloadEnabled.value)
        assertFalse(ZevBlockPreferences.isAutoUpdateDownloadEnabled(context))

        val available = AppUpdateManager.checkForUpdate(context)
        assertTrue(available is UpdateStatus.UpdateAvailable)
        assertEquals("v2099.0.0", (available as UpdateStatus.UpdateAvailable).release.tagName)
        assertTrue(AppUpdateManager.updateStatus.value is UpdateStatus.UpdateAvailable)

        // When enabled and no local APK exists, checkForUpdate triggers download automatically
        prefs.setAutoUpdateDownloadEnabled(true)
        val downloading = AppUpdateManager.checkForUpdate(context)
        assertTrue(downloading is UpdateStatus.Downloading)
        assertTrue(AppUpdateManager.getActiveDownloadIdForTest() >= 0L)
    }

    @Test
    fun checkForUpdate_reusesExistingNonEmptyApkForTag() = runBlocking {
        val existingApk = AppUpdateManager.getApkDestinationFile(context, "v2099.2.0")!!
        existingApk.parentFile?.mkdirs()
        existingApk.writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x05))

        AppUpdateManager.httpFetchOverride = {
            200 to releaseJson(tagName = "v2099.2.0", size = existingApk.length())
        }

        val status = AppUpdateManager.checkForUpdate(context)
        assertTrue("Expected ReadyToInstall when valid APK already exists, got $status", status is UpdateStatus.ReadyToInstall)
        assertEquals(existingApk.absolutePath, (status as UpdateStatus.ReadyToInstall).apkFile.absolutePath)
        assertEquals(-1L, AppUpdateManager.getActiveDownloadIdForTest())
    }

    // =========================================================================
    // 3. Dismissed-Tag Suppression vs Newer Tag Supersession Tests
    // =========================================================================

    @Test
    fun dismissedTag_suppressesSameTagUntilNewerTagAppears() = runBlocking {
        var nowMs = 5_000_000_000L
        var remoteTag = "v2099.0.0"
        AppUpdateManager.clockProvider = { nowMs }
        AppUpdateManager.httpFetchOverride = {
            200 to releaseJson(tagName = remoteTag)
        }

        // Disable auto-download first to get UpdateAvailable and dismiss it cleanly
        ZevBlockPreferences.setAutoUpdateDownloadEnabled(context, false)
        val initial = AppUpdateManager.checkForUpdateIfNeeded(context)
        assertTrue(initial is UpdateStatus.UpdateAvailable)

        AppUpdateManager.dismissUpdate(context)
        assertEquals("v2099.0.0", ZevBlockPreferences.getDismissedUpdateTag(context))
        assertTrue(AppUpdateManager.updateStatus.value is UpdateStatus.Idle)

        // Re-enable auto-download and advance past 30m cooldown; same tag stays suppressed on resume check
        ZevBlockPreferences.setAutoUpdateDownloadEnabled(context, true)
        nowMs += AppUpdateManager.UPDATE_CHECK_COOLDOWN_MS + 1_000L
        val suppressedOnResume = AppUpdateManager.checkForUpdateIfNeeded(context, force = false)
        assertTrue(suppressedOnResume is UpdateStatus.Idle)
        assertEquals("v2099.0.0", ZevBlockPreferences.getDismissedUpdateTag(context))

        // Explicit manual check shows UpdateAvailable for dismissed tag without auto-downloading
        val manualCheck = AppUpdateManager.checkForUpdate(context)
        assertTrue(manualCheck is UpdateStatus.UpdateAvailable)
        assertEquals("v2099.0.0", ZevBlockPreferences.getDismissedUpdateTag(context))

        // When a newer tag appears, dismissedTag is cleared and auto-download triggers
        remoteTag = "v2099.1.0"
        nowMs += AppUpdateManager.UPDATE_CHECK_COOLDOWN_MS + 1_000L
        val newerStatus = AppUpdateManager.checkForUpdateIfNeeded(context, force = false)
        assertNull(ZevBlockPreferences.getDismissedUpdateTag(context))
        assertTrue("Expected Downloading for newer tag, got $newerStatus", newerStatus is UpdateStatus.Downloading)
    }

    // =========================================================================
    // 4. Installer Selection & Error Paths Tests
    // =========================================================================

    @Test
    fun installApk_rejectsMissingOrEmptyFile() {
        val missingFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "missing-update.apk")
        AppUpdateManager.installApk(context, missingFile)
        assertTrue(AppUpdateManager.updateStatus.value is UpdateStatus.Error)

        val emptyFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "empty-update.apk").apply {
            writeBytes(ByteArray(0))
        }
        AppUpdateManager.installApk(context, emptyFile)
        assertTrue(AppUpdateManager.updateStatus.value is UpdateStatus.Error)
    }

    @Test
    fun installApk_nonDeviceOwner_usesUnknownAppsOrActionViewFlow() {
        val apkFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "ZevBlock-v2099.0.0.apk").apply {
            writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04))
        }

        // 1. Without install permission -> Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES
        AppUpdateManager.canRequestPackageInstallsOverride = { false }
        drainStartedActivities()
        AppUpdateManager.installApk(context, apkFile)

        val permissionIntent = Shadows.shadowOf(app).nextStartedActivity
        assertNotNull(permissionIntent)
        assertEquals(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, permissionIntent.action)

        // 2. With install permission -> ACTION_VIEW + FileProvider URI
        AppUpdateManager.canRequestPackageInstallsOverride = { true }
        AppUpdateManager.apkUriProviderOverride = { _, authority, file ->
            Uri.parse("content://$authority/downloaded_apks/${file.name}")
        }
        drainStartedActivities()
        AppUpdateManager.installApk(context, apkFile)

        val installIntent = Shadows.shadowOf(app).nextStartedActivity
        assertNotNull(installIntent)
        assertEquals(Intent.ACTION_VIEW, installIntent.action)
        assertEquals("application/vnd.android.package-archive", installIntent.type)
        assertEquals(
            Uri.parse("content://${context.packageName}.provider/downloaded_apks/${apkFile.name}"),
            installIntent.data
        )
        assertTrue((installIntent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0)
    }

    @Test
    fun installApk_deviceOwner_commitsPackageInstallerSessionAndHandlesCallbacks() {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val adminComponent = ComponentName(context, ShieldDeviceAdminReceiver::class.java)
        Shadows.shadowOf(dpm).setDeviceOwner(adminComponent)

        val apkFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "ZevBlock-v2099.0.0.apk").apply {
            writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x10, 0x20))
        }

        var committedSession: PackageInstaller.Session? = null
        var committedSender: IntentSender? = null
        AppUpdateManager.packageInstallerCommitOverride = { session, intentSender ->
            committedSession = session
            committedSender = intentSender
        }

        ZevBlockPreferences.setDismissedUpdateTag(context, "v2099.0.0")
        drainStartedActivities()
        AppUpdateManager.installApk(context, apkFile)

        // Device Owner uses PackageInstaller.Session, not ACTION_VIEW / unknown-apps settings
        assertNull(Shadows.shadowOf(app).nextStartedActivity)
        assertNotNull("Expected PackageInstaller.Session commit to be invoked", committedSession)
        assertNotNull("Expected commit IntentSender", committedSender)
        val packageInstaller = context.packageManager.packageInstaller
        val mySessions = packageInstaller.mySessions
        assertTrue("Expected committed PackageInstaller session", mySessions.isNotEmpty())
        val sessionId = mySessions.last().sessionId

        val commitAction = "${context.packageName}.INSTALL_COMMIT"

        // 1. STATUS_PENDING_USER_ACTION launches EXTRA_INTENT safely
        val confirmIntent = Intent("android.content.pm.action.CONFIRM_INSTALL")
        context.sendBroadcast(
            Intent(commitAction)
                .setPackage(context.packageName)
                .putExtra(PackageInstaller.EXTRA_SESSION_ID, sessionId)
                .putExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_PENDING_USER_ACTION)
                .putExtra(Intent.EXTRA_INTENT, confirmIntent)
        )
        Shadows.shadowOf(Looper.getMainLooper()).idle()
        val launchedConfirm = Shadows.shadowOf(app).nextStartedActivity
        assertNotNull(launchedConfirm)
        assertEquals("android.content.pm.action.CONFIRM_INSTALL", launchedConfirm.action)

        // 2. STATUS_SUCCESS clears dismissed tag and resets status to Idle
        context.sendBroadcast(
            Intent(commitAction)
                .setPackage(context.packageName)
                .putExtra(PackageInstaller.EXTRA_SESSION_ID, sessionId)
                .putExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_SUCCESS)
        )
        Shadows.shadowOf(Looper.getMainLooper()).idle()
        assertTrue(AppUpdateManager.updateStatus.value is UpdateStatus.Idle)
        assertNull(ZevBlockPreferences.getDismissedUpdateTag(context))
    }

    @Test
    fun installApk_deviceOwner_handlesSessionFailureStatusAndPreCommitFallback() {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val adminComponent = ComponentName(context, ShieldDeviceAdminReceiver::class.java)
        Shadows.shadowOf(dpm).setDeviceOwner(adminComponent)

        val apkFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "ZevBlock-v2099.0.0.apk").apply {
            writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04))
        }

        var committedSender: IntentSender? = null
        AppUpdateManager.packageInstallerCommitOverride = { _, intentSender ->
            committedSender = intentSender
        }

        // 1. Commit succeeds, then installer reports STATUS_FAILURE -> Error state
        AppUpdateManager.installApk(context, apkFile)
        assertNotNull("Expected commit IntentSender", committedSender)
        val sessionId = context.packageManager.packageInstaller.mySessions.last().sessionId
        context.sendBroadcast(
            Intent("${context.packageName}.INSTALL_COMMIT")
                .setPackage(context.packageName)
                .putExtra(PackageInstaller.EXTRA_SESSION_ID, sessionId)
                .putExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
                .putExtra(PackageInstaller.EXTRA_STATUS_MESSAGE, "INSTALL_FAILED_VERSION_DOWNGRADE")
        )
        Shadows.shadowOf(Looper.getMainLooper()).idle()
        val err = AppUpdateManager.updateStatus.value
        assertTrue(err is UpdateStatus.Error)
        assertTrue((err as UpdateStatus.Error).message.contains("INSTALL_FAILED_VERSION_DOWNGRADE"))

        // 2. Pre-commit session creation failure falls back cleanly to ACTION_VIEW flow
        AppUpdateManager.packageInstallerSessionCreatorOverride = { _, _ ->
            throw SecurityException("Simulated session creation failure")
        }
        AppUpdateManager.canRequestPackageInstallsOverride = { true }
        AppUpdateManager.apkUriProviderOverride = { _, authority, file ->
            Uri.parse("content://$authority/downloaded_apks/${file.name}")
        }
        drainStartedActivities()

        AppUpdateManager.installApk(context, apkFile)
        val fallbackIntent = Shadows.shadowOf(app).nextStartedActivity
        assertNotNull(fallbackIntent)
        assertEquals(Intent.ACTION_VIEW, fallbackIntent.action)
        assertEquals(
            Uri.parse("content://${context.packageName}.provider/downloaded_apks/${apkFile.name}"),
            fallbackIntent.data
        )
    }

    // =========================================================================
    // 5. Dashboard Error Banner Retry & Settings Auto-Download Toggle UI Tests
    // =========================================================================

    @Test
    fun dashboardScreen_displaysRetryableErrorNoticeAndRetryBypassesCooldown() {
        val nowMs = 9_000_000_000L
        AppUpdateManager.clockProvider = { nowMs }
        ZevBlockPreferences.setLastUpdateCheckMs(context, nowMs - 1_000L)

        var retryChecks = 0
        AppUpdateManager.httpFetchOverride = {
            retryChecks++
            200 to releaseJson(tagName = "v1.0.0")
        }
        setStatusViaReflection(UpdateStatus.Error("GitHub API responded with code 503"))

        val ownerStatus = DeviceOwnerStatus(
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

        composeRule.setContent {
            ZevBlockTheme {
                DashboardScreen(
                    deviceOwnerStatus = ownerStatus,
                    isVpnRunning = true,
                    isAccessibilityActive = true,
                    safeSearchEnabled = true,
                    hasPartnerConfigured = false,
                    isCooldownActive = false,
                    ruleCount = 10,
                    dnsLogs = emptyList(),
                    accessibilityLogs = emptyList(),
                    onToggleVpn = {},
                    onApplyLockdown = {},
                    onReleaseLockdown = {},
                    onNavigateToSetup = {}
                )
            }
        }

        // Cooldown prevents ON_RESUME from immediately wiping the displayed Error card
        composeRule.onNodeWithTag("app_update_error_card").assertIsDisplayed()
        composeRule.onNodeWithText("GitHub API responded with code 503").assertIsDisplayed()
        assertEquals(0, retryChecks)

        // Clicking Retry forces a fresh check bypassing the 30m cooldown
        composeRule.onNodeWithTag("app_update_retry_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000L) { retryChecks == 1 }
        assertEquals(1, retryChecks)
    }

    @Test
    fun settingsScreen_autoDownloadToggleUpdatesPreference() {
        val prefs = ZevBlockPreferences(context)
        val lockManager = TamperLockManager(context)
        val statsManager = ProtectionStatsManager(context, lockManager)
        val ownerStatus = DeviceOwnerStatus(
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

        assertTrue(prefs.autoUpdateDownloadEnabled.value)

        composeRule.setContent {
            ZevBlockTheme {
                SettingsScreen(
                    prefs = prefs,
                    tamperLockManager = lockManager,
                    statsManager = statsManager,
                    deviceOwnerStatus = ownerStatus,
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

        composeRule.onNodeWithTag("settings_lazy_column").performScrollToIndex(4)
        composeRule.onNodeWithTag("settings_auto_update_download_switch").assertIsDisplayed()
        composeRule.onNodeWithTag("settings_auto_update_download_switch").performClick()
        composeRule.waitForIdle()
        assertFalse(prefs.autoUpdateDownloadEnabled.value)
    }
}
