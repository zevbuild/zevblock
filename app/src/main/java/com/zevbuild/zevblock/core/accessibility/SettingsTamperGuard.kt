package com.zevbuild.zevblock.core.accessibility

import android.view.accessibility.AccessibilityNodeInfo
import java.util.concurrent.ConcurrentHashMap

/**
 * SettingsTamperGuard:
 * Inspects system Settings and Package Installer windows to prevent unauthorized tampering with
 * ZevBlock (App Info, Force Stop, Uninstall), Accessibility Service,
 * Device Administrator privilege, Always-On VPN, and Private DNS settings.
 */
class SettingsTamperGuard {

    companion object {
        const val PKG_SETTINGS = "com.android.settings"
        const val PKG_GOOGLE_SETTINGS = "com.google.android.settings"
        const val PKG_MIUI_SECURITY = "com.miui.securitycenter"
        const val PKG_SAMSUNG_SETTINGS = "com.samsung.android.settings"
        const val PKG_PACKAGE_INSTALLER = "com.android.packageinstaller"
        const val PKG_GOOGLE_PACKAGE_INSTALLER = "com.google.android.packageinstaller"

        private const val MAX_TRAVERSAL_DEPTH = 8
        private const val MAX_CHILD_COUNT = 64

        val PACKAGE_INSTALLER_PACKAGES = setOf(
            PKG_PACKAGE_INSTALLER,
            PKG_GOOGLE_PACKAGE_INSTALLER
        )

        val SETTINGS_PACKAGES = setOf(
            PKG_SETTINGS,
            PKG_GOOGLE_SETTINGS,
            PKG_MIUI_SECURITY,
            PKG_SAMSUNG_SETTINGS,
            PKG_PACKAGE_INSTALLER,
            PKG_GOOGLE_PACKAGE_INSTALLER
        )
    }

    var isEnabled: Boolean = true
    var targetAppName: String = "ZevBlock"
    var targetPackageName: String = "com.zevbuild.zevblock"

    private val wordRegexCache = ConcurrentHashMap<String, Regex>()

    /**
     * Inspects active settings or package installer window node hierarchy.
     */
    fun inspect(packageName: String, className: String?, rootNode: AccessibilityNodeInfo?): SettingsTamperEvent? {
        if (!isEnabled || !SETTINGS_PACKAGES.contains(packageName) || rootNode == null) {
            return null
        }

        val texts = collectNodeTexts(rootNode)
        if (texts.isEmpty()) return null

        // Package Installer uninstall dialog guard (do NOT block update/install prompts)
        if (PACKAGE_INSTALLER_PACKAGES.contains(packageName)) {
            if (isPackageInstallerUninstallDialog(texts)) {
                return SettingsTamperEvent(
                    target = "Package Installer Uninstall",
                    reason = "Prevented uninstalling ZevBlock via Package Installer."
                )
            }
            return null
        }

        // 1. Check if inspecting ZevBlock App Info page
        if (isTargetAppInfoPage(texts)) {
            return SettingsTamperEvent(
                target = "ZevBlock App Management",
                reason = "Prevented force-stop, uninstall, or data wipe attempt."
            )
        }

        // 2. Check if inspecting Accessibility Service configuration
        if (isAccessibilitySettingsPage(texts)) {
            return SettingsTamperEvent(
                target = "Accessibility Service Settings",
                reason = "Prevented disabling ZevBlock Anti-Tamper Service."
            )
        }

        // 3. Check if inspecting Device Administrator deactivation
        if (isDeviceAdminPage(texts)) {
            return SettingsTamperEvent(
                target = "Device Administrator Settings",
                reason = "Prevented deactivating Device Admin privilege."
            )
        }

        // 4. Check if inspecting VPN configuration (turning off Always-on VPN)
        if (isVpnSettingsPage(texts)) {
            return SettingsTamperEvent(
                target = "VPN & Always-On Settings",
                reason = "Prevented modifying Always-On VPN configuration."
            )
        }

        // 5. Check if modifying Private DNS dialog/editor (never block top-level Network & internet)
        if (isPrivateDnsSettingsPage(texts)) {
            return SettingsTamperEvent(
                target = "Private DNS Settings",
                reason = "Prevented changing Private DNS (DoT) configuration."
            )
        }

        return null
    }

    private fun isPackageInstallerUninstallDialog(texts: List<String>): Boolean {
        val mentionsTarget = containsAnyWord(texts, listOf(targetAppName, targetPackageName))
        if (!mentionsTarget) return false

        return containsAnyWord(
            texts,
            listOf("uninstall", "do you want to uninstall", "uninstall this app", "remove this app")
        )
    }

    private fun isTargetAppInfoPage(texts: List<String>): Boolean {
        val hasAppName = containsAnyWord(texts, listOf(targetAppName, targetPackageName))
        if (!hasAppName) return false

        // Whole-word match avoids false positives on "disabled" in notification/battery subpages
        return containsAnyWord(
            texts,
            listOf("uninstall", "force stop", "clear storage", "clear data", "disable")
        )
    }

    private fun isAccessibilitySettingsPage(texts: List<String>): Boolean {
        val hasServiceMention = containsAnySubstring(
            texts,
            listOf(
                "zevblock anti-tamper", "zevblock anti-tamper service", "zevblock",
                "shieldguard anti-tamper", "shieldguard anti-tamper service"
            )
        )
        if (!hasServiceMention) return false

        return containsAnyWord(texts, listOf("stop", "turn off", "deactivate", "use service"))
    }

    private fun isDeviceAdminPage(texts: List<String>): Boolean {
        val hasAdminMention = containsAnySubstring(
            texts,
            listOf(
                "zevblock device protection", "zevblock",
                "shieldguard os device protection", "device admin apps", "device administrators"
            )
        )
        if (!hasAdminMention) return false

        return containsAnyWord(texts, listOf("deactivate", "remove active admin", "turn off"))
    }

    private fun isVpnSettingsPage(texts: List<String>): Boolean {
        val hasVpnMention = containsAnyWord(
            texts,
            listOf("vpn", "zevblock dns sinkhole", "shieldguard dns sinkhole")
        )
        if (!hasVpnMention) return false

        // Whole-word match prevents "disconnected" on VPN list screens from triggering
        return containsAnyWord(
            texts,
            listOf("always-on vpn", "forget vpn", "disconnect", "block connections without vpn")
        )
    }

    private fun isPrivateDnsSettingsPage(texts: List<String>): Boolean {
        // Explicit Private DNS dialog/editor labels (never present on top-level Network & internet)
        if (containsAnySubstring(
                texts,
                listOf(
                    "private dns provider hostname",
                    "select private dns mode",
                    "enter hostname of dns provider",
                    "designated private dns",
                    "custom private dns"
                )
            )
        ) {
            return true
        }

        // Fallback for OEM Private DNS dialogs: requires "private dns" alongside BOTH
        // "off" AND ("automatic"/"auto") AND an action/option ("save"/"cancel"/"hostname"/"private dns provider")
        val hasPrivateDnsTitle = containsAnySubstring(texts, listOf("private dns"))
        if (!hasPrivateDnsTitle) return false

        val hasOffOption = containsAnyWord(texts, listOf("off"))
        val hasAutoOption = containsAnyWord(texts, listOf("automatic", "auto"))
        val hasDialogControls = containsAnyWord(texts, listOf("save", "cancel", "hostname")) ||
            containsAnySubstring(texts, listOf("private dns provider", "designated"))

        return hasOffOption && hasAutoOption && hasDialogControls
    }

    private fun containsAnySubstring(texts: List<String>, keywords: List<String>): Boolean {
        for (entry in texts) {
            for (kw in keywords) {
                if (entry.contains(kw.lowercase())) return true
            }
        }
        return false
    }

    private fun containsAnyWord(texts: List<String>, keywords: List<String>): Boolean {
        for (kw in keywords) {
            val kwLower = kw.lowercase()
            val regex = wordRegexCache.computeIfAbsent(kwLower) {
                Regex("""(^|[^a-z0-9])${Regex.escape(it)}([^a-z0-9]|$)""")
            }
            for (entry in texts) {
                if (regex.containsMatchIn(entry)) return true
            }
        }
        return false
    }

    private fun collectNodeTexts(rootNode: AccessibilityNodeInfo): List<String> {
        val result = ArrayList<String>(32)
        collectNodeTextsRecursive(rootNode, depth = 0, out = result)
        return result
    }

    private fun collectNodeTextsRecursive(
        node: AccessibilityNodeInfo?,
        depth: Int,
        out: MutableList<String>
    ) {
        if (node == null || depth > MAX_TRAVERSAL_DEPTH) return
        if (node.isPassword) return

        val text = node.text?.toString()?.trim()?.lowercase()
        if (!text.isNullOrEmpty()) {
            out.add(text)
        }
        val desc = node.contentDescription?.toString()?.trim()?.lowercase()
        if (!desc.isNullOrEmpty() && desc != text) {
            out.add(desc)
        }

        val count = node.childCount.coerceAtMost(MAX_CHILD_COUNT)
        for (i in 0 until count) {
            val child = node.getChild(i) ?: continue
            try {
                collectNodeTextsRecursive(child, depth + 1, out)
            } finally {
                safeRecycle(child)
            }
        }
    }

    private fun safeRecycle(node: AccessibilityNodeInfo?) {
        if (node == null) return
        try {
            @Suppress("DEPRECATION")
            node.recycle()
        } catch (_: Throwable) {
        }
    }
}

data class SettingsTamperEvent(
    val target: String,
    val reason: String
)
