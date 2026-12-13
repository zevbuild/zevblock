package com.zevbuild.zevblock

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToIndex
import androidx.test.core.app.ApplicationProvider
import com.zevbuild.zevblock.accessibility.ShieldAccessibilityService
import com.zevbuild.zevblock.core.admin.DeviceOwnerStatus
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.core.dns.SafeSearchManager
import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import com.zevbuild.zevblock.core.security.TamperLockManager
import com.zevbuild.zevblock.core.stats.DayStat
import com.zevbuild.zevblock.core.updater.AppUpdateManager
import com.zevbuild.zevblock.core.updater.UpdateStatus
import com.zevbuild.zevblock.ui.components.SpringBounceBox
import com.zevbuild.zevblock.ui.components.formatCooldownPurposeLabel
import com.zevbuild.zevblock.ui.qr.QrCodeGenerator
import com.zevbuild.zevblock.ui.screens.DashboardScreen
import com.zevbuild.zevblock.ui.screens.LogViewerScreen
import com.zevbuild.zevblock.ui.screens.VpnPermissionCard
import com.zevbuild.zevblock.ui.screens.WeeklyProtectionBarChart
import com.zevbuild.zevblock.ui.theme.DarkZevSemanticPalette
import com.zevbuild.zevblock.ui.theme.LightZevSemanticPalette
import com.zevbuild.zevblock.ui.theme.ZevBlockTheme
import com.zevbuild.zevblock.vpn.DnsBlockerVpnService
import com.zevbuild.zevblock.vpn.DomainCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class UiUxRedesignTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun zevBlockPreferences_persistsAndAppliesServiceTogglesWithoutUrlStorage() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefs = ZevBlockPreferences(context)

        prefs.setThemeMode(ZevBlockPreferences.THEME_LIGHT)
        prefs.setNotificationMode(ZevBlockPreferences.NOTIF_SPEED)
        prefs.setDevLabEnabled(true)
        prefs.setIncognitoBlockEnabled(false)
        prefs.setChatWarningEnabled(false)
        prefs.setSafeSearchEnabled(false)

        assertEquals(ZevBlockPreferences.THEME_LIGHT, prefs.themeMode.value)
        assertEquals(ZevBlockPreferences.NOTIF_SPEED, ZevBlockPreferences.getNotificationMode(context))
        assertTrue(prefs.devLabEnabled.value)
        assertFalse(ShieldAccessibilityService.isIncognitoBlockEnabled)
        assertFalse(ShieldAccessibilityService.isChatWarningEnabled)
        assertFalse(DnsBlockerVpnService.safeSearchManager.isEnabled)

        // Reset back cleanly and verify applyFromStorage restores
        prefs.setIncognitoBlockEnabled(true)
        prefs.setChatWarningEnabled(true)
        prefs.setSafeSearchEnabled(true)
        ZevBlockPreferences.applyFromStorage(context)
        assertTrue(ShieldAccessibilityService.isIncognitoBlockEnabled)
        assertTrue(ShieldAccessibilityService.isChatWarningEnabled)
        assertTrue(DnsBlockerVpnService.safeSearchManager.isEnabled)
    }

    @Test
    fun tamperLockManager_tracksPairingConfirmationAndCooldownConsumption() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val lockManager = TamperLockManager(context)
        lockManager.clearPartnerSecret()
        assertFalse(lockManager.isPairingConfirmed())

        // Newly generated key waits for partner's first verification before hiding in vault
        val secret = lockManager.setupNewPartnerSecret()
        assertFalse(lockManager.isPairingConfirmed())

        val step = (System.currentTimeMillis() / 1000L) / 30L
        val validCode = lockManager.generateTotpCodeForStep(secret, step)
        assertTrue(lockManager.verifyPartnerTotp(validCode))
        assertTrue(lockManager.isPairingConfirmed())

        // Cooldown consumption fails closed when cooldown is still running or inactive
        lockManager.startCooldown(60_000L)
        lockManager.setCooldownPurpose(TamperLockManager.COOLDOWN_PURPOSE_UNPAIR)
        assertEquals(TamperLockManager.COOLDOWN_PURPOSE_UNPAIR, lockManager.getCooldownPurpose())
        assertFalse(lockManager.consumeCompletedCooldown())
        lockManager.cancelCooldown()
    }

    @Test
    fun qrCodeGenerator_buildsIsoCompliantFinderTimingAndDarkModuleMatrix() {
        val uri = "otpauth://totp/ZevBlock:Partner?secret=JBSWY3DPEHPK3PXP&issuer=ZevBlock&algorithm=SHA1&digits=6&period=30"
        val matrix = QrCodeGenerator.encodeToMatrix(uri)
        val size = matrix.size

        // Standard QR sizes follow 4*V + 17 (V >= 1 -> size >= 21, and uri > 53 bytes -> V >= 4 -> >= 33)
        assertTrue("QR size must follow 4*V+17 formula and accommodate URI: $size", size >= 33 && (size - 17) % 4 == 0)
        assertEquals(size, matrix[0].size)

        // Verify Top-Left 7x7 finder corners & center 3x3
        for (r in 0..6) {
            assertTrue(matrix[r][0])
            assertTrue(matrix[r][6])
        }
        assertTrue(matrix[3][3])
        assertFalse(matrix[1][1])

        // Verify Top-Right & Bottom-Left finder outer borders
        assertTrue(matrix[0][size - 7])
        assertTrue(matrix[size - 7][0])

        // Mandatory dark module at (size - 8, 8)
        assertTrue(matrix[size - 8][8])

        // Timing pattern alternating along row 6
        assertTrue(matrix[6][8])
        assertFalse(matrix[6][9])
        assertTrue(matrix[6][10])
    }

    @Test
    fun safeSearchManager_describeMatchCoversAllSupportedEngines() {
        val manager = SafeSearchManager()
        assertNotNull(manager.describeMatch("www.google.co.in"))
        assertNotNull(manager.describeMatch("m.youtube.com"))
        assertNotNull(manager.describeMatch("www.bing.com"))
        assertNotNull(manager.describeMatch("duckduckgo.com"))
        assertNotNull(manager.describeMatch("search.yahoo.com"))
        assertNotNull(manager.describeMatch("search.brave.com"))
        assertNotNull(manager.describeMatch("www.qwant.com"))

        assertNull(manager.describeMatch("apis.google.com"))
        assertNull(manager.describeMatch("wikipedia.org"))
    }

    @Test
    fun dnsBlockerVpnService_inspectionAndSessionLogPauseWorkWithoutSideEffects() {
        DnsBlockerVpnService.clearSessionLogs()
        DnsBlockerVpnService.setSessionLogPaused(false)
        DnsBlockerVpnService.safeSearchManager.isEnabled = true

        val beforeTotal = DnsBlockerVpnService.totalQueriesCount.value

        // Read-only lookup inspects accurately across categories without inflating live counters
        val googleRes = DnsBlockerVpnService.inspectDomainLookup("https://www.google.co.in/search?q=test")
        assertEquals(DomainCategory.SAFESEARCH_VIP, googleRes.category)
        assertFalse(googleRes.isEditable)

        val adultRes = DnsBlockerVpnService.inspectDomainLookup("pornhub.com")
        assertEquals(DomainCategory.ADULT_SHIELD, adultRes.category)
        assertFalse(adultRes.isEditable)

        val invalidRes = DnsBlockerVpnService.inspectDomainLookup("notadomain")
        assertEquals(DomainCategory.INVALID, invalidRes.category)

        assertEquals(beforeTotal, DnsBlockerVpnService.totalQueriesCount.value)

        // Pausing session RAM log suppresses recording into recentLogs
        DnsBlockerVpnService.setSessionLogPaused(true)
        DnsBlockerVpnService.simulateDnsPipelineLookup("wikipedia.org")
        assertTrue(DnsBlockerVpnService.recentLogs.value.isEmpty())

        // Resuming records properly and Clear empties logs
        DnsBlockerVpnService.setSessionLogPaused(false)
        DnsBlockerVpnService.simulateDnsPipelineLookup("www.google.co.in")
        assertEquals(1, DnsBlockerVpnService.recentLogs.value.size)
        assertTrue(DnsBlockerVpnService.recentLogs.value.first().isSafeSearchRewritten)
        DnsBlockerVpnService.clearSessionLogs()
        assertTrue(DnsBlockerVpnService.recentLogs.value.isEmpty())
    }

    @Test
    fun brandLogoAndIconResources_resolveCleanly() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val drawableIds = listOf(
            R.drawable.ic_launcher_background,
            R.drawable.ic_launcher_foreground,
            R.drawable.ic_launcher_monochrome,
            R.drawable.ic_stat_zevblock_shield,
            R.drawable.ic_zevblock_mark,
            R.drawable.ic_zevblock_logo,
            R.mipmap.ic_launcher,
            R.mipmap.ic_launcher_round,
        )
        for (resId in drawableIds) {
            assertNotNull("Expected icon resource $resId to resolve cleanly", androidx.core.content.ContextCompat.getDrawable(context, resId))
        }
    }

    @Test
    fun zevThemePalettes_meetWcagAaContrastRatios() {
        fun channelLum(c: Float): Double =
            if (c <= 0.04045f) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)

        fun luminance(color: Color): Double =
            0.2126 * channelLum(color.red) +
                0.7152 * channelLum(color.green) +
                0.0722 * channelLum(color.blue)

        fun contrastRatio(fg: Color, bg: Color): Double {
            val l1 = luminance(fg)
            val l2 = luminance(bg)
            return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)
        }

        fun blend(fg: Color, bg: Color, alpha: Float): Color = Color(
            red = fg.red * alpha + bg.red * (1f - alpha),
            green = fg.green * alpha + bg.green * (1f - alpha),
            blue = fg.blue * alpha + bg.blue * (1f - alpha),
            alpha = 1f
        )

        listOf("Light" to LightZevSemanticPalette, "Dark" to DarkZevSemanticPalette).forEach { (name, palette) ->
            val surfaces = listOf(palette.background, palette.surface, palette.card)
            val textColors = listOf(
                "textPrimary" to palette.textPrimary,
                "textSecondary" to palette.textSecondary,
                "textMuted" to palette.textMuted,
                "green" to palette.green,
                "teal" to palette.teal,
                "amber" to palette.amber,
                "amberSoftText" to palette.amberSoftText,
                "red" to palette.red
            )
            for (bg in surfaces) {
                for ((fgName, fg) in textColors) {
                    val ratio = contrastRatio(fg, bg)
                    assertTrue("$name $fgName on bg must be >= 4.5:1 (was $ratio)", ratio >= 4.5)
                }
            }

            // Button foregrounds on button containers
            assertTrue("$name greenBtnFg", contrastRatio(palette.greenBtnFg, palette.greenBtn) >= 4.5)
            assertTrue("$name tealBtnFg", contrastRatio(palette.tealBtnFg, palette.teal) >= 4.5)
            assertTrue("$name amberBtnFg", contrastRatio(palette.amberBtnFg, palette.amber) >= 4.5)
            assertTrue("$name redBtnFg", contrastRatio(palette.redBtnFg, palette.redBtn) >= 4.5)

            // Tinted badge text on 16% surface
            assertTrue("$name red on 16% card", contrastRatio(palette.red, blend(palette.red, palette.card, 0.16f)) >= 4.5)
            assertTrue("$name green on 16% card", contrastRatio(palette.green, blend(palette.green, palette.card, 0.16f)) >= 4.5)
            assertTrue("$name teal on 16% card", contrastRatio(palette.teal, blend(palette.teal, palette.card, 0.16f)) >= 4.5)
        }
    }

    @Test
    fun formatCooldownPurposeLabel_returnsHumanReadableText() {
        assertEquals("Unpair Partner", formatCooldownPurposeLabel(TamperLockManager.COOLDOWN_PURPOSE_UNPAIR))
        assertEquals("Pause DNS VPN", formatCooldownPurposeLabel(TamperLockManager.COOLDOWN_PURPOSE_PAUSE_VPN))
        assertEquals("Release Hardware Lockdown", formatCooldownPurposeLabel(TamperLockManager.COOLDOWN_PURPOSE_RELEASE_LOCKDOWN))
        assertEquals("Settings Unlock", formatCooldownPurposeLabel(TamperLockManager.COOLDOWN_PURPOSE_UNLOCK))
    }

    @Test
    fun springBounceBox_exposesButtonSemanticsAndHandlesClick() {
        var clicked = false
        composeRule.setContent {
            ZevBlockTheme {
                SpringBounceBox(onClick = { clicked = true }) {
                    androidx.compose.material3.Text("Defense Layer")
                }
            }
        }
        composeRule.onNode(
            SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button)
        ).performClick()
        assertTrue(clicked)
    }

    @Test
    fun weeklyProtectionBarChart_preservesSelectionAndIncludesIncognito() {
        val initialDays = listOf(
            DayStat("Mon", "2026-12-07", totalBlocks = 5, dnsBlocked = 2, screenBlocked = 1, incognitoBlocked = 2, chatWarnings = 0, settingsBlocked = 0),
            DayStat("Today", "2026-12-13", totalBlocks = 1, dnsBlocked = 1, screenBlocked = 0, incognitoBlocked = 0, chatWarnings = 0, settingsBlocked = 0)
        )
        val updatedDays = listOf(
            DayStat("Mon", "2026-12-07", totalBlocks = 5, dnsBlocked = 2, screenBlocked = 1, incognitoBlocked = 2, chatWarnings = 0, settingsBlocked = 0),
            DayStat("Today", "2026-12-13", totalBlocks = 2, dnsBlocked = 2, screenBlocked = 0, incognitoBlocked = 0, chatWarnings = 0, settingsBlocked = 0)
        )
        var daysState by mutableStateOf(initialDays)

        composeRule.setContent {
            ZevBlockTheme {
                WeeklyProtectionBarChart(past7Days = daysState, streakDays = 3, isCoreActive = true)
            }
        }

        // Select Mon
        composeRule.onNodeWithText("Mon").performClick()
        composeRule.onNodeWithText("Mon: DNS 2 • Screen 1 • Incog 2 • Chat 0 • Tamper 0").assertIsDisplayed()

        // Emit updated stats (like 10s DNS flush) and ensure Mon stays selected
        daysState = updatedDays
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Mon: DNS 2 • Screen 1 • Incog 2 • Chat 0 • Tamper 0").assertIsDisplayed()
    }

    @Test
    fun dashboardScreen_safeSearchShowsStandbyWhenVpnIdleAndShowsDismissOnRecovery() {
        var dismissed = false
        val status = DeviceOwnerStatus(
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
                    deviceOwnerStatus = status,
                    isVpnRunning = false,
                    isAccessibilityActive = false,
                    safeSearchEnabled = true,
                    hasPartnerConfigured = false,
                    isCooldownActive = false,
                    isRecoveryNeeded = true,
                    isAccessibilityEnabledInOs = false,
                    ruleCount = 10,
                    dnsLogs = emptyList(),
                    accessibilityLogs = emptyList(),
                    onToggleVpn = {},
                    onApplyLockdown = {},
                    onReleaseLockdown = {},
                    onNavigateToSetup = {},
                    onDismissRecovery = { dismissed = true }
                )
            }
        }

        composeRule.onNodeWithText("Standby").assertIsDisplayed()
        composeRule.onNodeWithTag("dismiss_recovery_button").performClick()
        assertTrue(dismissed)
    }

    @Test
    fun dashboardScreen_displaysReadyToInstallUpdateCard() {
        val status = DeviceOwnerStatus(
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
        val tempApk = java.io.File.createTempFile("zevblock-test", ".apk").apply { deleteOnExit() }
        val statusField = AppUpdateManager::class.java.getDeclaredField("_updateStatus").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        val flow = statusField.get(AppUpdateManager) as kotlinx.coroutines.flow.MutableStateFlow<UpdateStatus>
        flow.value = UpdateStatus.ReadyToInstall(tempApk)
        try {
            composeRule.setContent {
                ZevBlockTheme {
                    DashboardScreen(
                        deviceOwnerStatus = status,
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
            composeRule.onNodeWithTag("app_update_ready_card").assertIsDisplayed()
            composeRule.onNodeWithText("Install Now").assertIsDisplayed()
        } finally {
            AppUpdateManager.dismissUpdate()
        }
    }

    @Test
    fun vpnPermissionCard_disablesButtonWhenRunning() {
        composeRule.setContent {
            ZevBlockTheme {
                VpnPermissionCard(
                    isRunning = true,
                    hasNotificationPermission = true,
                    onLaunchVpn = {}
                )
            }
        }
        composeRule.onNodeWithTag("activate_vpn_button").assertIsNotEnabled()
    }

    @Test
    fun logViewerScreen_filtersByLevelCategoryAndQuery() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        AppLogger.init(context)
        AppLogger.clear()
        AppLogger.i(LogCategory.VPN, "VpnTag", "Tunnel started cleanly")
        AppLogger.e(LogCategory.DNS, "DnsTag", "Upstream timeout occurred", IllegalStateException("socket timeout"))

        composeRule.setContent {
            ZevBlockTheme {
                LogViewerScreen(onBack = {})
            }
        }

        composeRule.onNodeWithTag("log_viewer_list").performScrollToIndex(0)
        composeRule.onNodeWithText("Tunnel started cleanly").assertIsDisplayed()
        composeRule.onNodeWithTag("log_viewer_list").performScrollToIndex(1)
        composeRule.onNodeWithText("Upstream timeout occurred").assertIsDisplayed()

        composeRule.onNodeWithText("Error").performClick()
        composeRule.onNodeWithText("Upstream timeout occurred").assertIsDisplayed()
        composeRule.onNodeWithText("Tunnel started cleanly").assertDoesNotExist()
    }
}
