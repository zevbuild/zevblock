package com.zevbuild.zevblock.core.accessibility

import android.view.accessibility.AccessibilityNodeInfo

/**
 * Extracts active URLs, address bar content, and detects Private/Incognito windows
 * across Chrome, Firefox, Brave, Edge, Samsung Internet, Opera, DuckDuckGo, Vivaldi, Kiwi, and Tor variants.
 */
class BrowserUrlExtractor {

    companion object {
        const val PKG_CHROME = "com.android.chrome"
        const val PKG_CHROME_BETA = "com.chrome.beta"
        const val PKG_CHROME_DEV = "com.chrome.dev"
        const val PKG_CHROME_CANARY = "com.chrome.canary"
        const val PKG_CHROMIUM = "org.chromium.chrome"

        const val PKG_FIREFOX = "org.mozilla.firefox"
        const val PKG_FIREFOX_FENIX = "org.mozilla.fenix"
        const val PKG_FIREFOX_FOCUS = "org.mozilla.focus"
        const val PKG_FIREFOX_BETA = "org.mozilla.firefox_beta"

        const val PKG_BRAVE = "com.brave.browser"
        const val PKG_EDGE = "com.microsoft.emmx"
        const val PKG_SAMSUNG_BROWSER = "com.sec.android.app.sbrowser"
        const val PKG_SAMSUNG_BROWSER_BETA = "com.sec.android.app.sbrowser.beta"

        const val PKG_OPERA = "com.opera.browser"
        const val PKG_OPERA_MINI = "com.opera.mini.native"
        const val PKG_OPERA_TOUCH = "com.opera.touch"
        const val PKG_OPERA_GX = "com.opera.gx"

        const val PKG_DUCKDUCKGO = "com.duckduckgo.mobile.android"
        const val PKG_KIWI = "com.kiwibrowser.browser"
        const val PKG_VIVALDI = "com.vivaldi.browser"
        const val PKG_TOR = "org.torproject.torbrowser"

        private const val MAX_HEURISTIC_DEPTH = 8
        private const val MAX_TEXT_SCAN_DEPTH = 6
        private const val MAX_CHILD_COUNT = 24

        private val CHROMIUM_VARIANTS = setOf(
            PKG_CHROME,
            PKG_CHROME_BETA,
            PKG_CHROME_DEV,
            PKG_CHROME_CANARY,
            PKG_CHROMIUM,
            PKG_BRAVE,
            PKG_KIWI,
            PKG_VIVALDI,
            "com.aloha.browser",
            "alohamobile.browser.lite"
        )

        private val FIREFOX_VARIANTS = setOf(
            PKG_FIREFOX,
            PKG_FIREFOX_FENIX,
            PKG_FIREFOX_FOCUS,
            PKG_FIREFOX_BETA,
            PKG_TOR
        )

        private val SAMSUNG_VARIANTS = setOf(
            PKG_SAMSUNG_BROWSER,
            PKG_SAMSUNG_BROWSER_BETA
        )

        private val OPERA_VARIANTS = setOf(
            PKG_OPERA,
            PKG_OPERA_MINI,
            PKG_OPERA_TOUCH,
            PKG_OPERA_GX
        )

        val SUPPORTED_BROWSERS = setOf(
            PKG_CHROME,
            PKG_CHROME_BETA,
            PKG_CHROME_DEV,
            PKG_CHROME_CANARY,
            PKG_CHROMIUM,
            PKG_FIREFOX,
            PKG_FIREFOX_FENIX,
            PKG_FIREFOX_FOCUS,
            PKG_FIREFOX_BETA,
            PKG_BRAVE,
            PKG_EDGE,
            PKG_SAMSUNG_BROWSER,
            PKG_SAMSUNG_BROWSER_BETA,
            PKG_OPERA,
            PKG_OPERA_MINI,
            PKG_OPERA_TOUCH,
            PKG_OPERA_GX,
            PKG_DUCKDUCKGO,
            PKG_KIWI,
            "mark.via.gp",
            PKG_VIVALDI,
            "com.aloha.browser",
            "alohamobile.browser.lite",
            "com.cloudmosa.puffinFree",
            PKG_TOR,
            "com.ucmobile.intl",
            "com.UCMobile",
            "com.mi.globalbrowser",
            "com.transsion.phoenix",
            "acr.browser.barebones",
            "com.pure.mini.browser"
        )

        // Known Address Bar View IDs
        private val URL_BAR_VIEW_IDS = listOf(
            "com.android.chrome:id/url_bar",
            "com.android.chrome:id/search_box_text",
            "com.chrome.beta:id/url_bar",
            "com.chrome.dev:id/url_bar",
            "com.chrome.canary:id/url_bar",
            "org.chromium.chrome:id/url_bar",
            "com.brave.browser:id/url_bar",
            "com.microsoft.emmx:id/url_bar",
            "org.mozilla.firefox:id/toolbar",
            "org.mozilla.firefox:id/mozac_browser_toolbar_url_view",
            "org.mozilla.fenix:id/toolbar_url",
            "org.mozilla.fenix:id/mozac_browser_toolbar_url_view",
            "org.mozilla.firefox_beta:id/mozac_browser_toolbar_url_view",
            "org.torproject.torbrowser:id/mozac_browser_toolbar_url_view",
            "com.sec.android.app.sbrowser:id/location_bar_edit_text",
            "com.sec.android.app.sbrowser.beta:id/location_bar_edit_text",
            "com.opera.browser:id/url_field",
            "com.opera.gx:id/url_field",
            "com.duckduckgo.mobile.android:id/omnibarTextInput",
            "com.kiwibrowser.browser:id/url_bar",
            "mark.via.gp:id/search_bar",
            "mark.via.gp:id/at",
            "com.vivaldi.browser:id/url_bar",
            "com.aloha.browser:id/url_bar"
        )
    }

    /**
     * Checks if the package name belongs to a supported web browser.
     */
    fun isSupportedBrowser(packageName: String): Boolean {
        return SUPPORTED_BROWSERS.contains(packageName)
    }

    /**
     * Scans the active window tree of a browser to extract current URL/search text.
     */
    fun extractUrl(rootNode: AccessibilityNodeInfo?): String? {
        if (rootNode == null) return null

        // 1. Fast ID lookup with guaranteed node recycling
        for (viewId in URL_BAR_VIEW_IDS) {
            val matchingNodes = try {
                rootNode.findAccessibilityNodeInfosByViewId(viewId)
            } catch (_: IllegalStateException) {
                null
            }
            if (!matchingNodes.isNullOrEmpty()) {
                var foundText: String? = null
                for (node in matchingNodes) {
                    try {
                        if (foundText == null && !node.isPassword) {
                            val text = node.text?.toString() ?: node.contentDescription?.toString()
                            if (!text.isNullOrBlank()) {
                                foundText = text.trim()
                            }
                        }
                    } finally {
                        safeRecycle(node)
                    }
                }
                if (foundText != null) return foundText
            }
        }

        // 2. Fallback heuristic: Traverse bounded node hierarchy looking for EditText in address bar
        return findUrlByHeuristic(rootNode, depth = 0)
    }

    private fun findUrlByHeuristic(node: AccessibilityNodeInfo?, depth: Int): String? {
        if (node == null || depth > MAX_HEURISTIC_DEPTH) return null
        if (node.isPassword) return null

        val className = node.className?.toString() ?: ""
        if (className.contains("EditText", ignoreCase = true)) {
            val text = node.text?.toString() ?: node.contentDescription?.toString()
            if (!text.isNullOrBlank() && (text.contains(".") || text.contains("/") || text.length > 2)) {
                return text.trim()
            }
        }

        val count = node.childCount.coerceAtMost(MAX_CHILD_COUNT)
        for (i in 0 until count) {
            val child = node.getChild(i) ?: continue
            val found = try {
                findUrlByHeuristic(child, depth + 1)
            } finally {
                safeRecycle(child)
            }
            if (found != null) return found
        }

        return null
    }

    /**
     * Detects if the current browser window is an Incognito or Private Browsing window.
     */
    fun isIncognitoOrPrivateWindow(packageName: String, rootNode: AccessibilityNodeInfo?): Boolean {
        if (rootNode == null) return false

        return when {
            packageName in CHROMIUM_VARIANTS -> detectChromeBraveIncognito(packageName, rootNode)
            packageName in FIREFOX_VARIANTS -> detectFirefoxPrivate(packageName, rootNode)
            packageName == PKG_EDGE -> detectEdgeInPrivate(rootNode)
            packageName in SAMSUNG_VARIANTS -> detectSamsungSecretMode(rootNode)
            packageName in OPERA_VARIANTS -> detectOperaPrivate(rootNode)
            packageName == PKG_DUCKDUCKGO -> detectDuckDuckGoPrivate(rootNode)
            isSupportedBrowser(packageName) -> detectGenericPrivateMode(rootNode)
            else -> false
        }
    }

    private fun hasAnyViewId(rootNode: AccessibilityNodeInfo, viewIds: List<String>): Boolean {
        for (viewId in viewIds) {
            val nodes = try {
                rootNode.findAccessibilityNodeInfosByViewId(viewId)
            } catch (_: IllegalStateException) {
                null
            }
            if (!nodes.isNullOrEmpty()) {
                for (node in nodes) {
                    safeRecycle(node)
                }
                return true
            }
        }
        return false
    }

    private fun detectChromeBraveIncognito(packageName: String, rootNode: AccessibilityNodeInfo): Boolean {
        val badgeIds = listOf(
            "$packageName:id/incognito_badge",
            "$packageName:id/incognito_tabs",
            "$packageName:id/incognito_tab_switch_button",
            "com.android.chrome:id/incognito_badge",
            "com.android.chrome:id/incognito_tabs"
        ).distinct()
        if (hasAnyViewId(rootNode, badgeIds)) return true

        return checkNodeTextContains(
            rootNode,
            listOf(
                "you've gone incognito",
                "incognito tab",
                "incognito mode",
                "private tab",
                "private window",
                "open in incognito"
            )
        )
    }

    private fun detectFirefoxPrivate(packageName: String, rootNode: AccessibilityNodeInfo): Boolean {
        val indicatorIds = listOf(
            "$packageName:id/private_browsing_indicator",
            "org.mozilla.fenix:id/private_browsing_indicator",
            "org.mozilla.firefox:id/private_browsing_indicator"
        ).distinct()
        if (hasAnyViewId(rootNode, indicatorIds)) return true

        return checkNodeTextContains(
            rootNode,
            listOf(
                "private browsing",
                "private tab",
                "private mode",
                "trackers blocked",
                "tor browser"
            )
        )
    }

    private fun detectEdgeInPrivate(rootNode: AccessibilityNodeInfo): Boolean {
        return checkNodeTextContains(rootNode, listOf("inprivate browsing", "inprivate tab", "inprivate"))
    }

    private fun detectSamsungSecretMode(rootNode: AccessibilityNodeInfo): Boolean {
        return checkNodeTextContains(rootNode, listOf("secret mode", "turn on secret mode", "turn off secret mode"))
    }

    private fun detectOperaPrivate(rootNode: AccessibilityNodeInfo): Boolean {
        return checkNodeTextContains(
            rootNode,
            listOf("private mode", "private tab", "you are in private mode", "private browsing", "incognito")
        )
    }

    private fun detectDuckDuckGoPrivate(rootNode: AccessibilityNodeInfo): Boolean {
        return checkNodeTextContains(
            rootNode,
            listOf("private tab", "private browsing", "incognito")
        )
    }

    private fun detectGenericPrivateMode(rootNode: AccessibilityNodeInfo): Boolean {
        return checkNodeTextContains(
            rootNode,
            listOf(
                "you've gone incognito",
                "incognito tab",
                "incognito mode",
                "private browsing",
                "private tab",
                "private mode",
                "secret mode",
                "inprivate"
            )
        )
    }

    private fun checkNodeTextContains(node: AccessibilityNodeInfo?, targets: List<String>, depth: Int = 0): Boolean {
        if (node == null || depth > MAX_TEXT_SCAN_DEPTH) return false
        if (node.isPassword) return false

        val text = node.text?.toString()?.lowercase() ?: ""
        val desc = node.contentDescription?.toString()?.lowercase() ?: ""

        for (target in targets) {
            if (text.contains(target) || desc.contains(target)) return true
        }

        val count = node.childCount.coerceAtMost(MAX_CHILD_COUNT)
        for (i in 0 until count) {
            val child = node.getChild(i) ?: continue
            val found = try {
                checkNodeTextContains(child, targets, depth + 1)
            } finally {
                safeRecycle(child)
            }
            if (found) return true
        }

        return false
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
