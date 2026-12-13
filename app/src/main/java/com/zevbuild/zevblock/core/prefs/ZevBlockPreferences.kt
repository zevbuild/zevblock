package com.zevbuild.zevblock.core.prefs

import android.content.Context
import android.content.SharedPreferences
import com.zevbuild.zevblock.accessibility.ShieldAccessibilityService
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.vpn.DnsBlockerVpnService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * ZevBlockPreferences:
 * Stores strictly non-identifying UI, notification, and guard configuration flags.
 * Per privacy rules, NEVER persists visited domains, URLs, search queries, or chat text.
 */
class ZevBlockPreferences(context: Context) {

    private val appContext = context.applicationContext
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _themeMode = MutableStateFlow(prefs.getString(KEY_THEME_MODE, THEME_DARK) ?: THEME_DARK)
    val themeMode: StateFlow<String> = _themeMode.asStateFlow()

    private val _notificationMode = MutableStateFlow(prefs.getString(KEY_NOTIFICATION_MODE, NOTIF_CLEAN) ?: NOTIF_CLEAN)
    val notificationMode: StateFlow<String> = _notificationMode.asStateFlow()

    private val _devLabEnabled = MutableStateFlow(prefs.getBoolean(KEY_DEV_LAB_ENABLED, false))
    val devLabEnabled: StateFlow<Boolean> = _devLabEnabled.asStateFlow()

    private val _hasCompletedOnboarding = MutableStateFlow(prefs.getBoolean(KEY_ONBOARDING_DONE, false))
    val hasCompletedOnboarding: StateFlow<Boolean> = _hasCompletedOnboarding.asStateFlow()

    private val _incognitoBlockEnabled = MutableStateFlow(prefs.getBoolean(KEY_INCOGNITO_BLOCK, true))
    val incognitoBlockEnabled: StateFlow<Boolean> = _incognitoBlockEnabled.asStateFlow()

    private val _nsfwFilterEnabled = MutableStateFlow(prefs.getBoolean(KEY_NSFW_FILTER, true))
    val nsfwFilterEnabled: StateFlow<Boolean> = _nsfwFilterEnabled.asStateFlow()

    private val _chatWarningEnabled = MutableStateFlow(prefs.getBoolean(KEY_CHAT_WARNING, true))
    val chatWarningEnabled: StateFlow<Boolean> = _chatWarningEnabled.asStateFlow()

    private val _settingsGuardEnabled = MutableStateFlow(prefs.getBoolean(KEY_SETTINGS_GUARD, true))
    val settingsGuardEnabled: StateFlow<Boolean> = _settingsGuardEnabled.asStateFlow()

    private val _exemptAccountingAppsEnabled =
        MutableStateFlow(prefs.getBoolean(KEY_EXEMPT_ACCOUNTING_APPS, true))
    val exemptAccountingAppsEnabled: StateFlow<Boolean> = _exemptAccountingAppsEnabled.asStateFlow()

    private val _safeSearchEnabled = MutableStateFlow(prefs.getBoolean(KEY_SAFESEARCH_ENABLED, true))
    val safeSearchEnabled: StateFlow<Boolean> = _safeSearchEnabled.asStateFlow()

    private val _autoUpdateDownloadEnabled = MutableStateFlow(prefs.getBoolean(KEY_AUTO_UPDATE_DOWNLOAD, true))
    val autoUpdateDownloadEnabled: StateFlow<Boolean> = _autoUpdateDownloadEnabled.asStateFlow()

    private val _dohEnabled = MutableStateFlow(prefs.getBoolean(KEY_DOH_ENABLED, true))
    val dohEnabled: StateFlow<Boolean> = _dohEnabled.asStateFlow()

    private val _dohProviderId = MutableStateFlow(
        normalizeDohProviderId(prefs.getString(KEY_DOH_PROVIDER_ID, DOH_PROVIDER_CLOUDFLARE_FAMILY))
    )
    val dohProviderId: StateFlow<String> = _dohProviderId.asStateFlow()

    init {
        AppLogger.init(appContext)
        applyToServices()
    }

    fun setThemeMode(mode: String) {
        val valid = when (mode) {
            THEME_LIGHT, THEME_SYSTEM, THEME_DARK -> mode
            else -> THEME_DARK
        }
        prefs.edit().putString(KEY_THEME_MODE, valid).apply()
        _themeMode.value = valid
    }

    fun setNotificationMode(mode: String) {
        val valid = if (mode == NOTIF_SPEED) NOTIF_SPEED else NOTIF_CLEAN
        prefs.edit().putString(KEY_NOTIFICATION_MODE, valid).apply()
        _notificationMode.value = valid
    }

    fun setDevLabEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_DEV_LAB_ENABLED, enabled).apply()
        _devLabEnabled.value = enabled
        AppLogger.i(LogCategory.SYSTEM, TAG, "Developer Lab toggled: enabled=$enabled")
    }

    fun setOnboardingCompleted(completed: Boolean) {
        prefs.edit().putBoolean(KEY_ONBOARDING_DONE, completed).apply()
        _hasCompletedOnboarding.value = completed
        AppLogger.i(LogCategory.SYSTEM, TAG, "Onboarding completed=$completed")
    }

    fun setVpnExpectedActive(expected: Boolean) {
        prefs.edit().putBoolean(KEY_VPN_EXPECTED_ACTIVE, expected).apply()
    }

    fun isVpnExpectedActive(): Boolean = prefs.getBoolean(KEY_VPN_EXPECTED_ACTIVE, false)

    fun setAccessibilityExpectedActive(expected: Boolean) {
        prefs.edit().putBoolean(KEY_A11Y_EXPECTED_ACTIVE, expected).apply()
    }

    fun isAccessibilityExpectedActive(): Boolean = prefs.getBoolean(KEY_A11Y_EXPECTED_ACTIVE, false)

    fun setIncognitoBlockEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_INCOGNITO_BLOCK, enabled).apply()
        _incognitoBlockEnabled.value = enabled
        ShieldAccessibilityService.isIncognitoBlockEnabled = enabled
        AppLogger.i(LogCategory.SECURITY, TAG, "Incognito guard toggled: enabled=$enabled")
    }

    fun setNsfwFilterEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_NSFW_FILTER, enabled).apply()
        _nsfwFilterEnabled.value = enabled
        ShieldAccessibilityService.isNsfwFilterEnabled = enabled
        AppLogger.i(LogCategory.SECURITY, TAG, "NSFW screen filter toggled: enabled=$enabled")
    }

    fun setChatWarningEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_CHAT_WARNING, enabled).apply()
        _chatWarningEnabled.value = enabled
        ShieldAccessibilityService.isChatWarningEnabled = enabled
        AppLogger.i(LogCategory.SECURITY, TAG, "Chat warning toggled: enabled=$enabled")
    }

    fun setSettingsGuardEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_SETTINGS_GUARD, enabled).apply()
        _settingsGuardEnabled.value = enabled
        ShieldAccessibilityService.isSettingsGuardEnabled = enabled
        AppLogger.i(LogCategory.SECURITY, TAG, "Settings tamper guard toggled: enabled=$enabled")
    }

    fun setExemptAccountingAppsEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_EXEMPT_ACCOUNTING_APPS, enabled).apply()
        _exemptAccountingAppsEnabled.value = enabled
        ShieldAccessibilityService.isAccountingAppExemptionEnabled = enabled
        AppLogger.i(LogCategory.ACCESSIBILITY, TAG, "Accounting/finance screen-text exemption toggled: enabled=$enabled")
    }

    fun setSafeSearchEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_SAFESEARCH_ENABLED, enabled).apply()
        _safeSearchEnabled.value = enabled
        DnsBlockerVpnService.safeSearchManager.isEnabled = enabled
        AppLogger.i(LogCategory.SECURITY, TAG, "SafeSearch VIP toggled: enabled=$enabled")
    }

    fun setAutoUpdateDownloadEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AUTO_UPDATE_DOWNLOAD, enabled).apply()
        _autoUpdateDownloadEnabled.value = enabled
        AppLogger.i(LogCategory.UPDATER, TAG, "Auto-download updates toggled: enabled=$enabled")
    }

    fun setDohEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_DOH_ENABLED, enabled).apply()
        _dohEnabled.value = enabled
        DnsBlockerVpnService.isDohEnabled = enabled
        AppLogger.i(LogCategory.DNS, TAG, "Encrypted DoH toggled: enabled=$enabled")
    }

    fun setDohProviderId(providerId: String) {
        val valid = normalizeDohProviderId(providerId)
        prefs.edit().putString(KEY_DOH_PROVIDER_ID, valid).apply()
        _dohProviderId.value = valid
        DnsBlockerVpnService.dohProviderId = valid
        AppLogger.i(LogCategory.DNS, TAG, "DoH upstream provider updated: provider=$valid")
    }

    fun isAutoUpdateDownloadEnabled(): Boolean =
        prefs.getBoolean(KEY_AUTO_UPDATE_DOWNLOAD, true)

    fun getDismissedUpdateTag(): String? =
        prefs.getString(KEY_DISMISSED_UPDATE_TAG, null)?.takeIf { it.isNotBlank() }

    fun setDismissedUpdateTag(tag: String?) {
        prefs.edit().apply {
            if (tag.isNullOrBlank()) {
                remove(KEY_DISMISSED_UPDATE_TAG)
            } else {
                putString(KEY_DISMISSED_UPDATE_TAG, tag)
            }
        }.apply()
    }

    fun getLastUpdateCheckMs(): Long = prefs.getLong(KEY_LAST_UPDATE_CHECK_MS, 0L)

    fun setLastUpdateCheckMs(timestampMs: Long) {
        prefs.edit().putLong(KEY_LAST_UPDATE_CHECK_MS, timestampMs).apply()
    }

    fun applyToServices() {
        ShieldAccessibilityService.isIncognitoBlockEnabled = _incognitoBlockEnabled.value
        ShieldAccessibilityService.isNsfwFilterEnabled = _nsfwFilterEnabled.value
        ShieldAccessibilityService.isChatWarningEnabled = _chatWarningEnabled.value
        ShieldAccessibilityService.isSettingsGuardEnabled = _settingsGuardEnabled.value
        ShieldAccessibilityService.isAccountingAppExemptionEnabled = _exemptAccountingAppsEnabled.value
        DnsBlockerVpnService.safeSearchManager.isEnabled = _safeSearchEnabled.value
        DnsBlockerVpnService.isDohEnabled = _dohEnabled.value
        DnsBlockerVpnService.dohProviderId = _dohProviderId.value
    }

    companion object {
        private const val TAG = "ZevBlockPreferences"
        const val PREFS_NAME = "zevblock_ui_preferences"
        const val THEME_DARK = "dark"
        const val THEME_LIGHT = "light"
        const val THEME_SYSTEM = "system"
        const val NOTIF_CLEAN = "clean"
        const val NOTIF_SPEED = "speed"
        const val DOH_PROVIDER_CLOUDFLARE_FAMILY = "cloudflare_family"
        const val DOH_PROVIDER_CLEANBROWSING = "cleanbrowsing_adult"

        private fun normalizeDohProviderId(providerId: String?): String = when (providerId) {
            DOH_PROVIDER_CLEANBROWSING -> DOH_PROVIDER_CLEANBROWSING
            else -> DOH_PROVIDER_CLOUDFLARE_FAMILY
        }

        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_NOTIFICATION_MODE = "notification_mode"
        private const val KEY_DEV_LAB_ENABLED = "dev_lab_enabled"
        private const val KEY_ONBOARDING_DONE = "onboarding_completed"
        private const val KEY_VPN_EXPECTED_ACTIVE = "vpn_expected_active"
        private const val KEY_A11Y_EXPECTED_ACTIVE = "a11y_expected_active"
        private const val KEY_INCOGNITO_BLOCK = "incognito_block_enabled"
        private const val KEY_NSFW_FILTER = "nsfw_filter_enabled"
        private const val KEY_CHAT_WARNING = "chat_warning_enabled"
        private const val KEY_SETTINGS_GUARD = "settings_guard_enabled"
        private const val KEY_EXEMPT_ACCOUNTING_APPS = "exempt_accounting_apps_enabled"
        private const val KEY_SAFESEARCH_ENABLED = "safesearch_enabled"
        private const val KEY_AUTO_UPDATE_DOWNLOAD = "auto_update_download_enabled"
        private const val KEY_DISMISSED_UPDATE_TAG = "dismissed_update_tag"
        private const val KEY_LAST_UPDATE_CHECK_MS = "last_update_check_ms"
        private const val KEY_DOH_ENABLED = "doh_enabled"
        private const val KEY_DOH_PROVIDER_ID = "doh_provider_id"

        fun applyFromStorage(context: Context) {
            ZevBlockPreferences(context).applyToServices()
        }

        fun getNotificationMode(context: Context): String {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return prefs.getString(KEY_NOTIFICATION_MODE, NOTIF_CLEAN) ?: NOTIF_CLEAN
        }

        fun isVpnExpectedActive(context: Context): Boolean {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return prefs.getBoolean(KEY_VPN_EXPECTED_ACTIVE, false)
        }

        fun isAutoUpdateDownloadEnabled(context: Context): Boolean {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return prefs.getBoolean(KEY_AUTO_UPDATE_DOWNLOAD, true)
        }

        fun setAutoUpdateDownloadEnabled(context: Context, enabled: Boolean) {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit().putBoolean(KEY_AUTO_UPDATE_DOWNLOAD, enabled).apply()
        }

        fun getDismissedUpdateTag(context: Context): String? {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return prefs.getString(KEY_DISMISSED_UPDATE_TAG, null)?.takeIf { it.isNotBlank() }
        }

        fun setDismissedUpdateTag(context: Context, tag: String?) {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit().apply {
                if (tag.isNullOrBlank()) {
                    remove(KEY_DISMISSED_UPDATE_TAG)
                } else {
                    putString(KEY_DISMISSED_UPDATE_TAG, tag)
                }
            }.apply()
        }

        fun getLastUpdateCheckMs(context: Context): Long {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return prefs.getLong(KEY_LAST_UPDATE_CHECK_MS, 0L)
        }

        fun setLastUpdateCheckMs(context: Context, timestampMs: Long) {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit().putLong(KEY_LAST_UPDATE_CHECK_MS, timestampMs).apply()
        }
    }
}
