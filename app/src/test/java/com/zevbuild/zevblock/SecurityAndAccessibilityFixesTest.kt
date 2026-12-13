package com.zevbuild.zevblock

import android.app.DownloadManager
import android.content.Context
import android.content.Intent
import android.database.MatrixCursor
import android.os.Environment
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ApplicationProvider
import com.zevbuild.zevblock.accessibility.ShieldAccessibilityService
import com.zevbuild.zevblock.core.accessibility.BrowserUrlExtractor
import com.zevbuild.zevblock.core.accessibility.NsfwContentDetector
import com.zevbuild.zevblock.core.accessibility.SettingsTamperGuard
import com.zevbuild.zevblock.core.admin.DeviceAdminManager
import com.zevbuild.zevblock.core.dns.DomainBlocklistMatcher
import com.zevbuild.zevblock.core.rules.CustomShieldRuleManager
import com.zevbuild.zevblock.core.rules.RuleOperationResult
import com.zevbuild.zevblock.core.rules.RuleType
import com.zevbuild.zevblock.core.security.CryptoKeyManager
import com.zevbuild.zevblock.core.security.TamperLockManager
import com.zevbuild.zevblock.core.stats.ProtectionStatsManager
import com.zevbuild.zevblock.core.updater.AppReleaseInfo
import com.zevbuild.zevblock.core.updater.AppUpdateManager
import com.zevbuild.zevblock.core.updater.UpdateStatus
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.File
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Locale

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SecurityAndAccessibilityFixesTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        context.getSharedPreferences("shieldguard_tamper_lock", Context.MODE_PRIVATE).edit().clear().commit()
        context.getSharedPreferences("zevblock_custom_rules_prefs", Context.MODE_PRIVATE).edit().clear().commit()
        context.getSharedPreferences("zevblock_protection_stats_prefs", Context.MODE_PRIVATE).edit().clear().commit()
        AppUpdateManager.dismissUpdate()
    }

    // =========================================================================
    // 1. TamperLockManager & CryptoKeyManager Fixes
    // =========================================================================

    @Test
    fun bypass_expiresAndCancelsEvenWithoutMainActivity() {
        val lockManager = TamperLockManager(context)
        lockManager.startTemporaryBypass(TamperLockManager.BYPASS_15_MIN_MS)
        assertTrue(lockManager.isBypassActive())
        assertTrue(TamperLockManager.isBypassActive(context))

        // Simulate 16 minutes passing while MainActivity is closed
        val prefs = context.getSharedPreferences("shieldguard_tamper_lock", Context.MODE_PRIVATE)
        val pastElapsed = SystemClock.elapsedRealtime()
        val pastWall = System.currentTimeMillis()
        // Advance Robolectric clock by 16 minutes
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idleFor(java.time.Duration.ofMinutes(16))

        assertFalse(TamperLockManager.isBypassActive(context))
        assertFalse(lockManager.isBypassActive())
        assertFalse(prefs.getBoolean("bypass_active", true))
        assertTrue(pastElapsed >= 0L && pastWall > 0L)
    }

    @Test
    fun bypass_tamperedSignatureFailsClosedImmediately() {
        val lockManager = TamperLockManager(context)
        lockManager.startTemporaryBypass(TamperLockManager.BYPASS_15_MIN_MS)
        assertTrue(TamperLockManager.isBypassActive(context))

        val prefs = context.getSharedPreferences("shieldguard_tamper_lock", Context.MODE_PRIVATE)
        prefs.edit().putString("bypass_signature", "0000forgedsignature").commit()

        assertFalse(TamperLockManager.isBypassActive(context))
        assertFalse(lockManager.isBypassActive())
        assertFalse(prefs.getBoolean("bypass_active", true))
    }

    @Test
    fun keystoreFailure_failsClosedForPartnerConfiguredAndKeyCorrupted() {
        val lockManager = TamperLockManager(context)
        assertFalse(lockManager.isPartnerConfigured())
        assertFalse(lockManager.hasEncryptedPartnerSecret())
        assertFalse(lockManager.isPartnerKeyCorrupted())

        // Simulate corrupted/unreadable Keystore ciphertext on disk
        val prefs = context.getSharedPreferences("shieldguard_tamper_lock", Context.MODE_PRIVATE)
        prefs.edit()
            .putString("partner_totp_secret_enc", "corrupt_iv:corrupt_ciphertext")
            .putBoolean("partner_pairing_confirmed", true)
            .commit()

        assertTrue(lockManager.hasEncryptedPartnerSecret())
        assertTrue(lockManager.isPartnerConfigured())
        assertNull(lockManager.getPartnerSecret())
        assertTrue(lockManager.isPartnerKeyCorrupted())
        assertTrue(lockManager.isPairingConfirmed())
        assertFalse(lockManager.verifyPartnerTotp("123456"))
    }

    @Test
    fun cryptoKeyManager_encryptDecryptAndFailClosed() {
        val enc = CryptoKeyManager.encrypt("JBSWY3DPEHPK3PXP")
        assertNotNull(enc)
        assertEquals("JBSWY3DPEHPK3PXP", CryptoKeyManager.decrypt(enc!!))
        assertNull(CryptoKeyManager.decrypt("invalid_payload"))
        assertNull(CryptoKeyManager.decryptBytes("aW52YWxpZA==:aW52YWxpZA=="))
    }

    @Test
    fun cooldown_corruptedStateFailsClosedAndCountsDown() {
        val lockManager = TamperLockManager(context)
        val prefs = context.getSharedPreferences("shieldguard_tamper_lock", Context.MODE_PRIVATE)

        // Simulate corrupted active cooldown while NOT paired — must still fail closed
        prefs.edit()
            .putBoolean("cooldown_active", true)
            .putString("cooldown_signature", "invalid_sig")
            .commit()

        val remaining = lockManager.getRemainingCooldownMs()
        assertEquals(TamperLockManager.DEFAULT_COOLDOWN_MS, remaining)
        assertTrue(lockManager.isCooldownActive())
        lockManager.cancelCooldown()
    }

    @Test
    fun cooldown_pairedCorruptedStateResetsToCountdownNotDeadlocked() {
        val lockManager = TamperLockManager(context)
        lockManager.setupNewPartnerSecret()
        val prefs = context.getSharedPreferences("shieldguard_tamper_lock", Context.MODE_PRIVATE)

        prefs.edit()
            .putBoolean("cooldown_active", true)
            .putString("cooldown_signature", "invalid_sig")
            .commit()

        val first = lockManager.getRemainingCooldownMs()
        assertEquals(TamperLockManager.DEFAULT_COOLDOWN_MS, first)

        // Advance time by 10 seconds: must count down instead of staying frozen at 5:00
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idleFor(java.time.Duration.ofSeconds(10))
        val after = lockManager.getRemainingCooldownMs()
        assertTrue("Expected cooldown to count down from $first, got $after", after in 1L until first)
    }

    @Test
    fun cooldown_unsignedCompletionFlagIsRejected() {
        val lockManager = TamperLockManager(context)
        val prefs = context.getSharedPreferences("shieldguard_tamper_lock", Context.MODE_PRIVATE)

        // Forge unsigned cooldown_completed=true
        prefs.edit()
            .putBoolean("cooldown_completed", true)
            .putString("cooldown_purpose", TamperLockManager.COOLDOWN_PURPOSE_UNPAIR)
            .commit()

        assertFalse(lockManager.isCooldownFinished())
        assertFalse(lockManager.consumeCompletedCooldown())
    }

    @Test
    fun totpLockout_preventsMultiDayRebootLockoutAndChecksBeforeRecordingMalformedAttempt() {
        val lockManager = TamperLockManager(context)
        lockManager.setupNewPartnerSecret()
        val prefs = context.getSharedPreferences("shieldguard_tamper_lock", Context.MODE_PRIVATE)

        // Simulate legacy pre-reboot elapsed timestamp 5 days in the future + wall 30s in future
        val nowWall = System.currentTimeMillis()
        prefs.edit()
            .putInt("totp_failed_attempts", 5)
            .putLong("totp_lockout_until_elapsed", SystemClock.elapsedRealtime() + 5L * 86_400_000L)
            .putLong("totp_lockout_until_wall", nowWall + 30_000L)
            .commit()

        val lockoutMs = lockManager.getLockoutRemainingMs()
        assertTrue("Lockout must be <= 15 min, was $lockoutMs", lockoutMs in 1L..(15 * 60 * 1000L))

        // Malformed code while locked out must NOT increment failed attempt counter
        val attemptsBefore = lockManager.getFailedAttemptsCount()
        assertFalse(lockManager.verifyPartnerTotp("abc"))
        assertEquals(attemptsBefore, lockManager.getFailedAttemptsCount())
    }

    @Test
    fun totp_emptyOrInvalidBase32DoesNotCrash() {
        val lockManager = TamperLockManager(context)
        assertEquals("", lockManager.generateTotpCodeForStep("", 0L))
        assertEquals("", lockManager.generateTotpCodeForStep("1890", 0L))
    }

    // =========================================================================
    // 2. SettingsTamperGuard Fixes
    // =========================================================================

    @Test
    fun settingsGuard_allowsNetworkAndInternetRowButBlocksPrivateDnsDialog() {
        val guard = SettingsTamperGuard()

        val networkScreen = buildNodeTree(
            "Network & internet", "Internet", "SIMs", "Airplane mode",
            "Hotspot & tethering", "VPN", "Private DNS", "Automatic"
        )
        assertNull(guard.inspect(SettingsTamperGuard.PKG_SETTINGS, null, networkScreen))

        val networkScreenOff = buildNodeTree(
            "Network & internet", "VPN", "Private DNS", "Off"
        )
        assertNull(guard.inspect(SettingsTamperGuard.PKG_SETTINGS, null, networkScreenOff))

        val privateDnsDialog = buildNodeTree(
            "Select private DNS mode", "Off", "Automatic", "Private DNS provider hostname", "Cancel", "Save"
        )
        val event = guard.inspect(SettingsTamperGuard.PKG_SETTINGS, null, privateDnsDialog)
        assertNotNull(event)
        assertEquals("Private DNS Settings", event!!.target)
    }

    @Test
    fun settingsGuard_avoidsDisconnectedAndDisabledFalsePositives() {
        val guard = SettingsTamperGuard()

        val vpnList = buildNodeTree("VPN", "ProtonVPN", "Disconnected", "ZevBlock DNS Sinkhole")
        assertNull(guard.inspect(SettingsTamperGuard.PKG_SETTINGS, null, vpnList))

        val appSubPage = buildNodeTree("ZevBlock", "Notifications", "Disabled", "Battery optimization")
        assertNull(guard.inspect(SettingsTamperGuard.PKG_SETTINGS, null, appSubPage))

        val appInfoPage = buildNodeTree("ZevBlock", "App info", "Uninstall", "Force stop")
        assertNotNull(guard.inspect(SettingsTamperGuard.PKG_SETTINGS, null, appInfoPage))
    }

    @Test
    fun settingsGuard_blocksPackageInstallerUninstallForZevBlockOnly() {
        val guard = SettingsTamperGuard()

        val uninstallZevBlock = buildNodeTree("ZevBlock", "Do you want to uninstall this app?", "Cancel", "OK")
        val event = guard.inspect(SettingsTamperGuard.PKG_GOOGLE_PACKAGE_INSTALLER, null, uninstallZevBlock)
        assertNotNull(event)
        assertEquals("Package Installer Uninstall", event!!.target)

        val updateZevBlock = buildNodeTree("ZevBlock", "Do you want to update this app?", "Cancel", "Update")
        assertNull(guard.inspect(SettingsTamperGuard.PKG_GOOGLE_PACKAGE_INSTALLER, null, updateZevBlock))

        val uninstallOther = buildNodeTree("Calculator", "Do you want to uninstall this app?", "Cancel", "OK")
        assertNull(guard.inspect(SettingsTamperGuard.PKG_PACKAGE_INSTALLER, null, uninstallOther))
    }

    // =========================================================================
    // 3. NsfwContentDetector Fixes
    // =========================================================================

    @Test
    fun nsfwDetector_preventsExplicitTldAndWordSubstringFalsePositives() {
        val detector = NsfwContentDetector()
        val benignInputs = listOf(
            "https://www.cambridge.org/dictionary",
            "https://www.camera.com/lens.cam",
            "https://portal.campus.edu/login",
            "https://www.adulteducation.org/courses",
            "https://www.tubefilter.com/news",
            "https://www.sexton.com/profile",
            "https://www.google.com/search?q=superficial+wound",
            "https://www.google.com/search?q=craniofacial+surgery",
            "https://www.google.com/search?q=atherosclerotic+disease"
        )
        for (input in benignInputs) {
            val res = detector.analyze(input)
            assertFalse("False positive for $input (matched '${res.matchedTerm}')", res.isNsfw)
        }

        // Real explicit TLDs and words still match
        assertTrue(detector.analyze("https://bestcams.xxx").isNsfw)
        assertTrue(detector.analyze("https://live.cam/room").isNsfw)
        assertTrue(detector.analyze("https://www.google.com/search?q=bestcams.xxx").isNsfw)
        assertTrue(detector.analyze("https://www.google.com/search?q=facial").isNsfw)
        assertTrue(detector.analyze("https://www.google.com/search?q=masturbation").isNsfw)
    }

    // =========================================================================
    // 4. BrowserUrlExtractor & ShieldAccessibilityService Fixes
    // =========================================================================

    @Test
    fun browserUrlExtractor_detectsIncognitoAcrossExtendedBrowserVariants() {
        val extractor = BrowserUrlExtractor()

        val chromeBetaTree = buildNodeTree("You've gone incognito", "New incognito tab")
        assertTrue(extractor.isIncognitoOrPrivateWindow("com.chrome.beta", chromeBetaTree))

        val operaGxTree = buildNodeTree("Private mode", "Open private tab")
        assertTrue(extractor.isIncognitoOrPrivateWindow("com.opera.gx", operaGxTree))

        val ddgTree = buildNodeTree("Private browsing", "Search privately")
        assertTrue(extractor.isIncognitoOrPrivateWindow("com.duckduckgo.mobile.android", ddgTree))

        val torTree = buildNodeTree("Tor Browser", "Private tab")
        assertTrue(extractor.isIncognitoOrPrivateWindow("org.torproject.torbrowser", torTree))

        val vivaldiTree = buildNodeTree("Incognito tab")
        assertTrue(extractor.isIncognitoOrPrivateWindow("com.vivaldi.browser", vivaldiTree))

        val normalTree = buildNodeTree("Wikipedia", "Main Page")
        assertFalse(extractor.isIncognitoOrPrivateWindow("com.chrome.beta", normalTree))
    }

    @Test
    fun shieldAccessibilityService_isMessagingAppAvoidsImdbFalsePositive() {
        assertFalse(ShieldAccessibilityService.isMessagingApp("com.imdb.mobile"))
        assertFalse(ShieldAccessibilityService.isMessagingApp("com.adobe.image"))
        assertFalse(ShieldAccessibilityService.isMessagingApp("com.example.import"))

        assertTrue(ShieldAccessibilityService.isMessagingApp("com.whatsapp"))
        assertTrue(ShieldAccessibilityService.isMessagingApp("org.telegram.messenger"))
        assertTrue(ShieldAccessibilityService.isMessagingApp("com.example.im"))
        assertTrue(ShieldAccessibilityService.isMessagingApp("com.example.im.client"))
    }

    // =========================================================================
    // 5. ProtectionStatsManager Fixes
    // =========================================================================

    @Test
    fun protectionStats_sharesPendingDnsCountersAcrossInstancesAndHandlesInactiveStreak() {
        val lockManager = TamperLockManager(context)
        val vpnInstance = ProtectionStatsManager(context, lockManager)
        val uiInstance = ProtectionStatsManager(context, lockManager)

        // Record DNS blocks on VPN instance (unflushed < 10s), flush via UI instance
        vpnInstance.recordDnsQuery(isBlocked = true, isSafeSearch = true)
        vpnInstance.recordDnsQuery(isBlocked = true, isSafeSearch = false)
        uiInstance.flushDnsCounters()

        assertEquals(2L, uiInstance.todayStat.value.dnsBlocked)
        assertEquals(2L, vpnInstance.todayStat.value.dnsBlocked)
        assertEquals(2L, uiInstance.allTimeTotalBlocks.value)

        // Simulate stale historical stats from 10 days ago with no recent activity -> streak = 0
        val prefs = context.getSharedPreferences("zevblock_protection_stats_prefs", Context.MODE_PRIVATE)
        val cal = Calendar.getInstance().apply { add(Calendar.DAY_OF_YEAR, -10) }
        val oldDate = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(cal.time)
        prefs.edit()
            .putString("last_active_date", oldDate)
            .putLong("streak_start_timestamp", cal.timeInMillis)
            .commit()
        uiInstance.refreshStats()
        assertEquals(0, uiInstance.streakDays.value)
    }

    // =========================================================================
    // 6. CustomShieldRuleManager Fixes
    // =========================================================================

    @Test
    fun customRules_normalizesDomainsKeysByTypeAndSealsPendingRemovals() {
        val lockManager = TamperLockManager(context)
        val matcher = DomainBlocklistMatcher()
        val detector = NsfwContentDetector()
        val manager = CustomShieldRuleManager(context, lockManager, matcher, detector)

        // Scheme, port, path, query stripped cleanly
        val res = manager.addDomain("HTTPS://Distract.Example.COM:8443/feed?sort=top#hash")
        assertTrue(res is RuleOperationResult.Success)
        assertTrue(manager.customDomains.value.contains("distract.example.com"))

        // Hardcoded adult domain with path still rejected
        val adultRes = manager.addDomain("https://pornhub.com/channels")
        assertTrue(adultRes is RuleOperationResult.ProtectedBySystem)

        // Same string as domain & keyword do not collide in pending_removals_json
        assertTrue(manager.addDomain("overlap.test") is RuleOperationResult.Success)
        assertTrue(manager.addKeyword("overlap.test") is RuleOperationResult.Success)
        manager.requestCooldownRemoval("overlap.test", RuleType.DOMAIN)
        manager.requestCooldownRemoval("overlap.test", RuleType.KEYWORD)
        assertEquals(2, manager.pendingRemovals.value.size)

        // Tampering remainingMs to 0 without valid HMAC signature resets cooldown instead of removing
        val prefs = context.getSharedPreferences("zevblock_custom_rules_prefs", Context.MODE_PRIVATE)
        val json = JSONObject(prefs.getString("pending_removals_json", "{}")!!)
        val key = "DOMAIN:overlap.test"
        json.getJSONObject(key).put("remainingMs", 0L)
        prefs.edit().putString("pending_removals_json", json.toString()).commit()

        val finalizeAttempt = manager.finalizeCooldownRemoval("overlap.test", RuleType.DOMAIN)
        assertTrue(finalizeAttempt is RuleOperationResult.CooldownStarted)
        assertTrue(manager.customDomains.value.contains("overlap.test"))
    }

    // =========================================================================
    // 7. AppUpdateManager Fixes
    // =========================================================================

    @Test
    fun appUpdateManager_cleanVersionAndStatusChecks() {
        assertEquals("1.2", AppUpdateManager.cleanVersion("release-1.2"))
        assertEquals("3.0", AppUpdateManager.cleanVersion("v3.0-stable"))
        assertEquals("2026.12.13.2", AppUpdateManager.cleanVersion("v2026.12.13.2-rc1"))

        assertTrue(AppUpdateManager.isNewerVersion("1.2", "release-1.3"))
        assertFalse(AppUpdateManager.isNewerVersion("2.0", "release-1.9"))
    }

    @Test
    fun appUpdateManager_rejectsFailedDownloadBroadcastAndUnregistersPreviousReceiver() {
        val release = AppReleaseInfo(
            tagName = "v99.0-test",
            versionName = "99.0",
            releaseTitle = "Test Release",
            releaseNotes = "Notes",
            downloadUrl = "https://github.com/zevbuild/zevblock/releases/download/v99.0-test/ZevBlock.apk"
        )

        // Verify parseDownloadStatus parses both failed and successful cursors cleanly
        val failedCursor = MatrixCursor(arrayOf(DownloadManager.COLUMN_STATUS, DownloadManager.COLUMN_REASON))
        failedCursor.addRow(arrayOf(DownloadManager.STATUS_FAILED, DownloadManager.ERROR_HTTP_DATA_ERROR))
        val (failedStatus, failedReason) = AppUpdateManager.parseDownloadStatus(failedCursor)
        assertEquals(DownloadManager.STATUS_FAILED, failedStatus)
        assertEquals(DownloadManager.ERROR_HTTP_DATA_ERROR, failedReason)

        val successCursor = MatrixCursor(arrayOf(DownloadManager.COLUMN_STATUS, DownloadManager.COLUMN_REASON))
        successCursor.addRow(arrayOf(DownloadManager.STATUS_SUCCESSFUL, 0))
        val (okStatus, _) = AppUpdateManager.parseDownloadStatus(successCursor)
        assertEquals(DownloadManager.STATUS_SUCCESSFUL, okStatus)

        // Enqueue twice to verify prior receiver is unregistered cleanly without leaks
        AppUpdateManager.downloadApk(context, release)
        val firstId = AppUpdateManager.getActiveDownloadIdForTest()
        AppUpdateManager.downloadApk(context, release)
        val secondId = AppUpdateManager.getActiveDownloadIdForTest()
        assertTrue("Expected non-negative distinct IDs, got first=$firstId second=$secondId", firstId >= 0L && secondId >= 0L && secondId != firstId)
        assertTrue(AppUpdateManager.updateStatus.value is UpdateStatus.Downloading)

        // Spoofed/stale broadcast with prior download ID is ignored
        context.sendBroadcast(
            Intent(DownloadManager.ACTION_DOWNLOAD_COMPLETE)
                .putExtra(DownloadManager.EXTRA_DOWNLOAD_ID, firstId)
        )
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
        assertTrue(AppUpdateManager.updateStatus.value is UpdateStatus.Downloading)

        // Broadcast for active ID when DownloadManager status != STATUS_SUCCESSFUL fails closed (Error, not ReadyToInstall)
        context.sendBroadcast(
            Intent(DownloadManager.ACTION_DOWNLOAD_COMPLETE)
                .putExtra(DownloadManager.EXTRA_DOWNLOAD_ID, secondId)
        )
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
        assertTrue(AppUpdateManager.updateStatus.value is UpdateStatus.Error)

        // Missing APK file rejected by installApk
        val missingFile = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "nonexistent.apk")
        AppUpdateManager.installApk(context, missingFile)
        assertTrue(AppUpdateManager.updateStatus.value is UpdateStatus.Error)
        AppUpdateManager.dismissUpdate()
    }

    // =========================================================================
    // 8. DeviceAdminManager & device_admin_rules.xml Fixes
    // =========================================================================

    @Test
    fun deviceAdminManager_isolatesPolicyFailuresAndRulesTrimmed() {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as android.app.admin.DevicePolicyManager
        val adminManager = DeviceAdminManager(context)
        Shadows.shadowOf(dpm).setDeviceOwner(adminManager.adminComponent)

        assertTrue(adminManager.applyAntiBypassLockdown())
        assertTrue(adminManager.isUninstallBlocked())
        assertTrue(adminManager.releaseAntiBypassLockdown())
        assertFalse(adminManager.isUninstallBlocked())

        // Verify unused dangerous policies were removed from device_admin_rules.xml
        val parser = context.resources.getXml(R.xml.device_admin_rules)
        val tags = mutableListOf<String>()
        var eventType = parser.eventType
        while (eventType != org.xmlpull.v1.XmlPullParser.END_DOCUMENT) {
            if (eventType == org.xmlpull.v1.XmlPullParser.START_TAG) {
                tags.add(parser.name)
            }
            eventType = parser.next()
        }
        assertFalse(tags.contains("wipe-data"))
        assertFalse(tags.contains("reset-password"))
        assertFalse(tags.contains("disable-camera"))
    }

    private fun buildNodeTree(vararg texts: String): AccessibilityNodeInfo {
        val root = AccessibilityNodeInfo.obtain()
        val shadowRoot = Shadows.shadowOf(root)
        for (label in texts) {
            val child = AccessibilityNodeInfo.obtain()
            child.text = label
            shadowRoot.addChild(child)
        }
        return root
    }
}
