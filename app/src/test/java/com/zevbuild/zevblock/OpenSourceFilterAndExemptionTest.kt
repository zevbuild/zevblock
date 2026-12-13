package com.zevbuild.zevblock

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import com.zevbuild.zevblock.accessibility.ShieldAccessibilityService
import com.zevbuild.zevblock.core.accessibility.BrowserUrlExtractor
import com.zevbuild.zevblock.core.accessibility.NsfwContentDetector
import com.zevbuild.zevblock.core.accessibility.SettingsTamperGuard
import com.zevbuild.zevblock.core.accessibility.TrustedAppExemptions
import com.zevbuild.zevblock.core.admin.DeviceOwnerStatus
import com.zevbuild.zevblock.core.dns.AdultFilterPreset
import com.zevbuild.zevblock.core.dns.DomainBlocklistMatcher
import com.zevbuild.zevblock.core.dns.FeedFetchResult
import com.zevbuild.zevblock.core.dns.OpenSourceFilterManager
import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import com.zevbuild.zevblock.core.rules.CustomShieldRuleManager
import com.zevbuild.zevblock.core.security.TamperLockManager
import com.zevbuild.zevblock.core.stats.ProtectionStatsManager
import com.zevbuild.zevblock.ui.screens.CustomRulesScreen
import com.zevbuild.zevblock.ui.screens.SettingsScreen
import com.zevbuild.zevblock.ui.theme.ZevBlockTheme
import com.zevbuild.zevblock.vpn.DnsBlockerVpnService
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
import java.io.BufferedReader
import java.io.StringReader

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class OpenSourceFilterAndExemptionTest {

    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        context.getSharedPreferences(ZevBlockPreferences.PREFS_NAME, Context.MODE_PRIVATE).edit().clear().commit()
        context.getSharedPreferences("shieldguard_tamper_lock", Context.MODE_PRIVATE).edit().clear().commit()
        context.getSharedPreferences("zevblock_custom_rules_prefs", Context.MODE_PRIVATE).edit().clear().commit()
        context.getSharedPreferences("zevblock_protection_stats_prefs", Context.MODE_PRIVATE).edit().clear().commit()
        OpenSourceFilterManager.resetForTest(context)
        DnsBlockerVpnService.blocklistMatcher.replaceSyncedAdultDomains(emptySet())
        ShieldAccessibilityService.isAccountingAppExemptionEnabled = true
    }

    @After
    fun tearDown() {
        OpenSourceFilterManager.resetForTest(context)
        DnsBlockerVpnService.blocklistMatcher.replaceSyncedAdultDomains(emptySet())
        ShieldAccessibilityService.isAccountingAppExemptionEnabled = true
    }

    // =========================================================================
    // 1. TrustedAppExemptions (Option B Fixed Allowlist)
    // =========================================================================

    @Test
    fun trustedAppExemptions_coversAccountingFinanceAndCalculatorPackages() {
        val extractor = BrowserUrlExtractor()
        val expectedExemptPackages = listOf(
            "com.microsoft.office.excel",
            "com.google.android.apps.docs.editors.sheets",
            "cn.wps.moffice_eng",
            "com.zoho.sheet.android",
            "com.zoho.books",
            "com.zoho.invoicegenerator",
            "com.mobisystems.office",
            "solutions.tally.gettallydata",
            "com.intuit.qbaccounting",
            "in.android.vyapar",
            "com.vaibhavkalpe.android.khatabook",
            "com.google.android.apps.nbu.paisa.user",
            "com.phonepe.app",
            "net.one97.paytm",
            "in.org.npci.upiapp",
            "com.google.android.calculator"
        )

        for (pkg in expectedExemptPackages) {
            assertTrue(
                "Expected $pkg to be screen-text exempt",
                TrustedAppExemptions.isScreenTextExemptApp(pkg, extractor::isSupportedBrowser)
            )
        }
    }

    @Test
    fun trustedAppExemptions_neverExemptsBrowsersSettingsMessagingOrUnknown() {
        val extractor = BrowserUrlExtractor()
        val neverExemptPackages = listOf(
            "",
            "   ",
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.brave.browser",
            SettingsTamperGuard.PKG_SETTINGS,
            SettingsTamperGuard.PKG_GOOGLE_PACKAGE_INSTALLER,
            "com.whatsapp",
            "org.telegram.messenger",
            "com.discord",
            "com.example.untrusted.app"
        )

        for (pkg in neverExemptPackages) {
            assertFalse(
                "Expected $pkg NOT to be exempt",
                TrustedAppExemptions.isScreenTextExemptApp(pkg, extractor::isSupportedBrowser)
            )
        }

        // Even if a browser predicate returns true for an otherwise-exempt package, browser check wins
        assertFalse(
            TrustedAppExemptions.isScreenTextExemptApp("com.google.android.apps.docs.editors.sheets") { true }
        )
    }

    @Test
    fun accountingExemptionPreference_defaultsTruePersistsAndSyncsToService() {
        val prefs = ZevBlockPreferences(context)
        assertTrue(prefs.exemptAccountingAppsEnabled.value)
        assertTrue(ShieldAccessibilityService.isAccountingAppExemptionEnabled)

        prefs.setExemptAccountingAppsEnabled(false)
        assertFalse(prefs.exemptAccountingAppsEnabled.value)
        assertFalse(ShieldAccessibilityService.isAccountingAppExemptionEnabled)

        // Reset in-memory flag and verify applyFromStorage restores persisted false
        ShieldAccessibilityService.isAccountingAppExemptionEnabled = true
        ZevBlockPreferences.applyFromStorage(context)
        assertFalse(ShieldAccessibilityService.isAccountingAppExemptionEnabled)

        prefs.setExemptAccountingAppsEnabled(true)
        assertTrue(ShieldAccessibilityService.isAccountingAppExemptionEnabled)
    }

    // =========================================================================
    // 2. DomainBlocklistMatcher Open-Source Parsing & Non-Bypassability
    // =========================================================================

    @Test
    fun domainBlocklistMatcher_syncedAdultDomainsAreNonBypassableAndCounted() {
        val matcher = DomainBlocklistMatcher()
        val baseCount = matcher.getRuleCount()

        matcher.replaceSyncedAdultDomains(setOf("synced-adult.example", "cdn-adult.test"))
        assertEquals(2, matcher.getSyncedAdultRuleCount())
        assertEquals(baseCount + 2, matcher.getRuleCount())

        assertTrue(matcher.isHardcodedAdultDomain("synced-adult.example"))
        assertTrue(matcher.isHardcodedAdultDomain("sub.synced-adult.example"))
        assertTrue(matcher.isBlocked("sub.synced-adult.example").isBlocked)

        // Allowlist must NOT bypass synced adult baseline
        matcher.addAllowedDomain("synced-adult.example")
        matcher.addAllowedDomain("sub.synced-adult.example")
        assertTrue(matcher.isBlocked("synced-adult.example").isBlocked)
        assertTrue(matcher.isBlocked("sub.synced-adult.example").isBlocked)
    }

    @Test
    fun domainBlocklistMatcher_loadFromReaderParsesHostsWildcardPlainAndAdblock() {
        val matcher = DomainBlocklistMatcher()
        val sampleFeed = """
            # Sample mixed blocklist
            ! Adblock comment
            0.0.0.0 hosts-zero.example # inline comment
            127.0.0.1 hosts-loopback.example
            *.wildcard-rule.example
            ||adblock-rule.example^
            plain-rule.example
        """.trimIndent()

        val loaded = matcher.loadFromReader(BufferedReader(StringReader(sampleFeed)))
        assertEquals(5, loaded)
        assertTrue(matcher.isBlocked("sub.hosts-zero.example").isBlocked)
        assertTrue(matcher.isBlocked("hosts-loopback.example").isBlocked)
        assertTrue(matcher.isBlocked("sub.wildcard-rule.example").isBlocked)
        assertTrue(matcher.isBlocked("adblock-rule.example").isBlocked)
        assertTrue(matcher.isBlocked("plain-rule.example").isBlocked)
    }

    // =========================================================================
    // 3. OpenSourceFilterManager Caching, ETag/304, Wi-Fi-Only & Toggles
    // =========================================================================

    @Test
    fun openSourceFilterManager_validatesOnlyPinnedHttpsUrls() {
        for (preset in AdultFilterPreset.entries) {
            assertTrue(OpenSourceFilterManager.isValidFeedUrl(preset.primaryUrl))
            preset.mirrorUrl?.let { assertTrue(OpenSourceFilterManager.isValidFeedUrl(it)) }
        }
        assertFalse(OpenSourceFilterManager.isValidFeedUrl("http://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt"))
        assertFalse(OpenSourceFilterManager.isValidFeedUrl("https://untrusted.example.com/hosts.txt"))
        assertFalse(OpenSourceFilterManager.isValidFeedUrl("not a url"))
    }

    @Test
    fun openSourceFilterManager_syncNowCachesParsesAndSupportsEtag304() = runBlocking {
        var nowMs = 1_000_000L
        OpenSourceFilterManager.clockProvider = { nowMs }
        OpenSourceFilterManager.init(context)

        val seenIfNoneMatch = mutableListOf<String?>()
        var returnNotModified = false
        OpenSourceFilterManager.httpFetchOverride = { url, ifNoneMatch, _ ->
            seenIfNoneMatch.add(ifNoneMatch)
            if (returnNotModified) {
                FeedFetchResult(statusCode = 304)
            } else if (url.contains("hagezi")) {
                FeedFetchResult(
                    statusCode = 200,
                    body = "*.hagezi-adult.example\n||hagezi-adblock.example^\n".toByteArray(Charsets.UTF_8),
                    etag = "\"hagezi-v1\""
                )
            } else {
                FeedFetchResult(
                    statusCode = 200,
                    body = "0.0.0.0 stevenblack-adult.example\nstevenblack-plain.example\n".toByteArray(Charsets.UTF_8),
                    etag = "\"sb-v1\""
                )
            }
        }

        val matcher = DomainBlocklistMatcher()
        assertTrue(OpenSourceFilterManager.syncNow(context, bypassWifiCheck = true, matcher = matcher))
        assertEquals(nowMs, OpenSourceFilterManager.syncState.value.lastSyncMs)
        assertEquals(4, OpenSourceFilterManager.syncState.value.totalSyncedDomains)
        assertTrue(matcher.isBlocked("sub.hagezi-adult.example").isBlocked)
        assertTrue(matcher.isBlocked("hagezi-adblock.example").isBlocked)
        assertTrue(matcher.isBlocked("stevenblack-adult.example").isBlocked)
        assertTrue(matcher.isBlocked("stevenblack-plain.example").isBlocked)

        // Cold load from disk cache into a fresh matcher requires zero network calls
        val freshMatcher = DomainBlocklistMatcher()
        val cachedLoaded = OpenSourceFilterManager.loadCachedFeedsIntoMatcher(context, freshMatcher)
        assertEquals(4, cachedLoaded)
        assertTrue(freshMatcher.isBlocked("sub.hagezi-adult.example").isBlocked)

        // Second sync sends ETag and preserves cached rules on 304 Not Modified
        seenIfNoneMatch.clear()
        returnNotModified = true
        nowMs += 86_400_000L
        assertTrue(OpenSourceFilterManager.syncNow(context, bypassWifiCheck = true, matcher = matcher))
        assertTrue(seenIfNoneMatch.contains("\"hagezi-v1\""))
        assertTrue(seenIfNoneMatch.contains("\"sb-v1\""))
        assertTrue(matcher.isBlocked("stevenblack-adult.example").isBlocked)

        // Disabling one preset immediately removes its domains from matcher
        OpenSourceFilterManager.setPresetEnabled(context, AdultFilterPreset.STEVENBLACK_PORN, false)
        OpenSourceFilterManager.loadCachedFeedsIntoMatcher(context, matcher)
        assertFalse(matcher.isBlocked("stevenblack-adult.example").isBlocked)
        assertTrue(matcher.isBlocked("sub.hagezi-adult.example").isBlocked)
    }

    @Test
    fun openSourceFilterManager_respectsWifiOnlyOnSyncIfDueAndBypassesOnManualSyncNow() = runBlocking {
        var nowMs = 5_000_000L
        OpenSourceFilterManager.clockProvider = { nowMs }
        OpenSourceFilterManager.init(context)
        OpenSourceFilterManager.setAutoSyncEnabled(context, true)
        OpenSourceFilterManager.setWifiOnly(context, true)

        var metered = true
        OpenSourceFilterManager.isMeteredNetworkOverride = { metered }

        var fetchCount = 0
        OpenSourceFilterManager.httpFetchOverride = { _, _, _ ->
            fetchCount++
            FeedFetchResult(
                statusCode = 200,
                body = "0.0.0.0 metered-test.example\n".toByteArray(Charsets.UTF_8)
            )
        }

        val matcher = DomainBlocklistMatcher()
        // Background syncIfDue must defer when on metered network + wifiOnly=true
        assertFalse(OpenSourceFilterManager.syncIfDue(context, matcher))
        assertEquals(0, fetchCount)

        // Manual syncNow(bypassWifiCheck=true) overrides metered restriction
        assertTrue(OpenSourceFilterManager.syncNow(context, bypassWifiCheck = true, matcher = matcher))
        assertTrue(fetchCount > 0)

        // Immediate syncIfDue on unmetered network skips because 24h interval hasn't elapsed
        val countAfterManual = fetchCount
        metered = false
        assertFalse(OpenSourceFilterManager.syncIfDue(context, matcher))
        assertEquals(countAfterManual, fetchCount)
    }

    // =========================================================================
    // 4. SettingsScreen Accounting & Banking Screen Exemption Switch UI
    // =========================================================================

    @Test
    fun settingsScreen_accountingExemptionSwitch_unpairedTogglesDirectly() {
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
        composeRule.onNodeWithTag("settings_accounting_exemption_switch")
            .performScrollTo()
            .assertIsDisplayed()
            .assertIsOn()
            .performClick()
        composeRule.waitForIdle()

        assertFalse(prefs.exemptAccountingAppsEnabled.value)
        assertFalse(ShieldAccessibilityService.isAccountingAppExemptionEnabled)
    }

    @Test
    fun settingsScreen_accountingExemptionSwitch_pairedRequiresPartnerToEnableOnly() {
        val prefs = ZevBlockPreferences(context)
        prefs.setExemptAccountingAppsEnabled(false)

        val lockManager = TamperLockManager(context)
        val secret = lockManager.setupNewPartnerSecret()
        val step = (System.currentTimeMillis() / 1000L) / 30L
        assertTrue(lockManager.verifyPartnerTotp(lockManager.generateTotpCodeForStep(secret, step)))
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
        composeRule.onNodeWithTag("settings_accounting_exemption_switch")
            .performScrollTo()
            .assertIsOff()
            .performClick()
        composeRule.waitForIdle()

        // Enabling exemption while paired must prompt Partner gate before applying
        composeRule.onNodeWithText("Partner Confirmation").assertIsDisplayed()
        assertFalse(prefs.exemptAccountingAppsEnabled.value)

        val nextCode = lockManager.generateTotpCodeForStep(secret, step + 1L)
        composeRule.onNodeWithTag("partner_gate_otp_input").performTextInput(nextCode)
        composeRule.onNodeWithTag("partner_gate_confirm_button").performClick()
        composeRule.waitForIdle()

        assertTrue(prefs.exemptAccountingAppsEnabled.value)
        assertTrue(ShieldAccessibilityService.isAccountingAppExemptionEnabled)

        // Disabling exemption restores stricter screening without Partner gate
        composeRule.onNodeWithTag("settings_accounting_exemption_switch")
            .performScrollTo()
            .performClick()
        composeRule.waitForIdle()
        assertFalse(prefs.exemptAccountingAppsEnabled.value)
    }

    // =========================================================================
    // 5. CustomRulesScreen Open-Source Adult Filter Feeds & Partner Gate UI
    // =========================================================================

    @Test
    fun customRulesScreen_segment2DisplaysOpenSourceFeedsAndSyncNowUpdatesCounts() {
        val lockManager = TamperLockManager(context)
        val matcher = DnsBlockerVpnService.blocklistMatcher
        val ruleManager = CustomShieldRuleManager(context, lockManager, matcher, NsfwContentDetector.shared)

        OpenSourceFilterManager.clockProvider = { 2_000_000L }
        OpenSourceFilterManager.httpFetchOverride = { url, _, _ ->
            val domain = if (url.contains("hagezi")) "hagezi-ui.example" else "sb-ui.example"
            FeedFetchResult(statusCode = 200, body = "$domain\n".toByteArray(Charsets.UTF_8))
        }

        composeRule.setContent {
            ZevBlockTheme {
                CustomRulesScreen(
                    ruleManager = ruleManager,
                    tamperLockManager = lockManager,
                    hasPartnerConfigured = false,
                    onNavigateToPartnerSetup = {}
                )
            }
        }

        composeRule.onNodeWithTag("rules_segment_2").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("custom_rules_lazy_column")
            .performScrollToNode(hasTestTag("open_source_feeds_card"))
        composeRule.onNodeWithText("Open-Source Adult Filter Feeds").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("HaGeZi NSFW").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("~1.7 MB").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("StevenBlack Porn").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("OISD NSFW").performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithTag("open_source_sync_now_button").performScrollTo().performClick()
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            val state = OpenSourceFilterManager.syncState.value
            !state.isSyncing && state.totalSyncedDomains >= 2
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("open_source_synced_count").performScrollTo().assertIsDisplayed()
        assertTrue(matcher.isBlocked("hagezi-ui.example").isBlocked)
        assertTrue(matcher.isBlocked("sb-ui.example").isBlocked)
    }

    @Test
    fun customRulesScreen_disablingPresetOrAutoSyncInvokesPartnerGate() {
        val lockManager = TamperLockManager(context)
        val ruleManager = CustomShieldRuleManager(context, lockManager, DnsBlockerVpnService.blocklistMatcher, NsfwContentDetector.shared)

        var gateCalls = 0
        var pendingAuthorizedCallback: (() -> Unit)? = null

        composeRule.setContent {
            ZevBlockTheme {
                CustomRulesScreen(
                    ruleManager = ruleManager,
                    tamperLockManager = lockManager,
                    hasPartnerConfigured = true,
                    onNavigateToPartnerSetup = {},
                    onRequestPartnerGate = { _, _, onAuthorized ->
                        gateCalls++
                        pendingAuthorizedCallback = onAuthorized
                    }
                )
            }
        }

        composeRule.onNodeWithTag("rules_segment_2").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("custom_rules_lazy_column")
            .performScrollToNode(hasTestTag("open_source_feeds_card"))

        // 1. Disabling active preset requires Partner gate
        composeRule.onNodeWithTag("open_source_preset_switch_${AdultFilterPreset.HAGEZI_NSFW.id}")
            .performScrollTo()
            .assertIsOn()
            .performClick()
        composeRule.waitForIdle()

        assertEquals(1, gateCalls)
        assertTrue(OpenSourceFilterManager.getEnabledPresetIds(context).contains(AdultFilterPreset.HAGEZI_NSFW.id))

        pendingAuthorizedCallback?.invoke()
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            !OpenSourceFilterManager.getEnabledPresetIds(context).contains(AdultFilterPreset.HAGEZI_NSFW.id)
        }
        composeRule.waitForIdle()
        assertFalse(OpenSourceFilterManager.getEnabledPresetIds(context).contains(AdultFilterPreset.HAGEZI_NSFW.id))

        // 2. Disabling Auto-Sync requires Partner gate
        composeRule.onNodeWithTag("open_source_auto_sync_switch")
            .performScrollTo()
            .assertIsOn()
            .performClick()
        composeRule.waitForIdle()

        assertEquals(2, gateCalls)
        assertTrue(OpenSourceFilterManager.isAutoSyncEnabled(context))

        pendingAuthorizedCallback?.invoke()
        composeRule.waitForIdle()
        assertFalse(OpenSourceFilterManager.isAutoSyncEnabled(context))

        // 3. Wi-Fi-Only toggle does not disable protection and requires no Partner gate
        composeRule.onNodeWithTag("open_source_wifi_only_switch")
            .performScrollTo()
            .assertIsOn()
            .performClick()
        composeRule.waitForIdle()

        assertEquals(2, gateCalls)
        assertFalse(OpenSourceFilterManager.isWifiOnly(context))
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
}
