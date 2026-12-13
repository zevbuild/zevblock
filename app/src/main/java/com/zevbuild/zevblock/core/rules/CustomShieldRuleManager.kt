package com.zevbuild.zevblock.core.rules

import android.content.Context
import android.os.SystemClock
import android.util.Log
import com.zevbuild.zevblock.core.accessibility.NsfwContentDetector
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.core.dns.DomainBlocklistMatcher
import com.zevbuild.zevblock.core.security.TamperLockManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject

/**
 * CustomShieldRuleManager:
 * Manages user-defined custom blocked domains and keywords with a zero-bypass guarantee.
 *
 * Security Principles:
 * 1. Additive Shield: Users can add trigger words or distracting/harmful domains at any time.
 * 2. Permanent Baseline: Built-in adult blocklists and keywords can NEVER be unblocked or removed.
 * 3. Dual-Protection Removal: Removing a custom rule requires EITHER:
 *    - Valid 6-digit Partner TOTP authorization, OR
 *    - A 24-hour hardware-clock cooldown delay to prevent impulsive relapse.
 */
class CustomShieldRuleManager(
    context: Context,
    private val tamperLockManager: TamperLockManager,
    private val blocklistMatcher: DomainBlocklistMatcher,
    private val nsfwContentDetector: NsfwContentDetector
) {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _customDomains = MutableStateFlow<Set<String>>(emptySet())
    val customDomains: StateFlow<Set<String>> = _customDomains.asStateFlow()

    private val _customKeywords = MutableStateFlow<Set<String>>(emptySet())
    val customKeywords: StateFlow<Set<String>> = _customKeywords.asStateFlow()

    private val _pendingRemovals = MutableStateFlow<List<PendingRemovalItem>>(emptyList())
    val pendingRemovals: StateFlow<List<PendingRemovalItem>> = _pendingRemovals.asStateFlow()

    init {
        AppLogger.init(appContext)
        loadPersistedRules()
    }

    /**
     * Loads saved custom rules from disk and synchronizes with DNS sinkhole and screen scraper.
     */
    @Synchronized
    fun loadPersistedRules() {
        val domainSet = prefs.getStringSet(KEY_CUSTOM_DOMAINS, emptySet())?.toMutableSet() ?: mutableSetOf()
        val keywordSet = prefs.getStringSet(KEY_CUSTOM_KEYWORDS, emptySet())?.toMutableSet() ?: mutableSetOf()

        _customDomains.value = domainSet.toSet()
        _customKeywords.value = keywordSet.toSet()

        // Sync with active filter engines
        blocklistMatcher.setCustomBlockedDomains(domainSet)
        nsfwContentDetector.setCustomKeywords(keywordSet)

        loadPendingRemovals()
        Log.i(TAG, "Loaded ${domainSet.size} custom domains and ${keywordSet.size} custom keywords.")
        AppLogger.i(LogCategory.RULES, TAG, "Loaded ${domainSet.size} custom domains and ${keywordSet.size} custom keywords")
    }

    /**
     * Normalizes a domain or URL input by stripping scheme, userinfo, path, query, fragment, port,
     * and trailing dots (e.g. `https://example.com:8443/path?q=1` -> `example.com`).
     */
    private fun normalizeDomainInput(rawDomain: String): String {
        var s = rawDomain.lowercase().trim()
        if (s.isEmpty()) return ""

        val schemeIdx = s.indexOf("://")
        if (schemeIdx != -1) {
            s = s.substring(schemeIdx + 3)
        } else if (s.startsWith("//")) {
            s = s.substring(2)
        }

        val pathOrQueryIdx = s.indexOfAny(charArrayOf('/', '?', '#'))
        if (pathOrQueryIdx != -1) {
            s = s.substring(0, pathOrQueryIdx)
        }

        val atIdx = s.lastIndexOf('@')
        if (atIdx != -1) {
            s = s.substring(atIdx + 1)
        }

        val colonIdx = s.indexOf(':')
        if (colonIdx != -1) {
            s = s.substring(0, colonIdx)
        }

        return s.trim().trimEnd('.')
    }

    private fun isValidDomainHost(host: String): Boolean {
        if (host.length < 3 || !host.contains('.')) return false
        if (host.startsWith('.') || host.contains("..")) return false
        return DOMAIN_HOST_REGEX.matches(host)
    }

    /**
     * Adds a custom domain to the DNS sinkhole.
     * Prevents adding duplicates or overriding built-in system adult rules.
     */
    @Synchronized
    fun addDomain(rawDomain: String): RuleOperationResult {
        val clean = normalizeDomainInput(rawDomain)
        if (!isValidDomainHost(clean)) {
            return RuleOperationResult.InvalidInput("Please enter a valid domain format (e.g., example.com)")
        }

        // Built-in adult domains are permanently blocked by baseline OS safeguards
        if (blocklistMatcher.isHardcodedAdultDomain(clean)) {
            return RuleOperationResult.ProtectedBySystem("Domain '$clean' is already permanently blocked by ZevBlock system safeguards.")
        }

        val current = _customDomains.value.toMutableSet()
        if (current.contains(clean)) {
            return RuleOperationResult.AlreadyExists("Domain '$clean' is already in your custom blocklist.")
        }

        current.add(clean)
        prefs.edit().putStringSet(KEY_CUSTOM_DOMAINS, current).apply()
        _customDomains.value = current.toSet()
        blocklistMatcher.setCustomBlockedDomains(current)

        Log.i(TAG, "Added custom blocked domain (total=${current.size})")
        AppLogger.i(LogCategory.RULES, TAG, "Added custom domain rule (total=${current.size})")
        return RuleOperationResult.Success("Successfully blocked domain '$clean'")
    }

    /**
     * Adds a custom keyword for on-screen inspection and chat detection.
     */
    @Synchronized
    fun addKeyword(rawKeyword: String): RuleOperationResult {
        val clean = rawKeyword.lowercase().trim()
        if (clean.length < 2) {
            return RuleOperationResult.InvalidInput("Keyword must be at least 2 characters long.")
        }

        if (nsfwContentDetector.isBuiltInKeyword(clean)) {
            return RuleOperationResult.ProtectedBySystem("Keyword '$clean' is already permanently filtered by baseline safeguards.")
        }

        val current = _customKeywords.value.toMutableSet()
        if (current.contains(clean)) {
            return RuleOperationResult.AlreadyExists("Keyword '$clean' is already in your custom keyword shield.")
        }

        current.add(clean)
        prefs.edit().putStringSet(KEY_CUSTOM_KEYWORDS, current).apply()
        _customKeywords.value = current.toSet()
        nsfwContentDetector.setCustomKeywords(current)

        Log.i(TAG, "Added custom blocked keyword (total=${current.size})")
        AppLogger.i(LogCategory.RULES, TAG, "Added custom keyword rule (total=${current.size})")
        return RuleOperationResult.Success("Successfully added keyword '$clean' to screen and chat shield.")
    }

    /**
     * Removes a custom domain immediately using Partner TOTP authentication.
     */
    @Synchronized
    fun removeDomainWithTotp(domain: String, totpCode: String): RuleOperationResult {
        val clean = normalizeDomainInput(domain).ifEmpty { domain.lowercase().trim() }
        if (!tamperLockManager.verifyPartnerTotp(totpCode)) {
            AppLogger.w(LogCategory.RULES, TAG, "Partner TOTP failed for domain rule removal")
            return RuleOperationResult.TotpFailed("Invalid Partner TOTP code. Removal denied.")
        }
        executeDomainRemoval(clean)
        cancelPendingRemoval(clean, RuleType.DOMAIN)
        AppLogger.i(LogCategory.RULES, TAG, "Removed custom domain via Partner TOTP")
        return RuleOperationResult.Success("Partner verified: Domain '$clean' removed.")
    }

    /**
     * Removes a custom keyword immediately using Partner TOTP authentication.
     */
    @Synchronized
    fun removeKeywordWithTotp(keyword: String, totpCode: String): RuleOperationResult {
        val clean = keyword.lowercase().trim()
        if (!tamperLockManager.verifyPartnerTotp(totpCode)) {
            AppLogger.w(LogCategory.RULES, TAG, "Partner TOTP failed for keyword rule removal")
            return RuleOperationResult.TotpFailed("Invalid Partner TOTP code. Removal denied.")
        }
        executeKeywordRemoval(clean)
        cancelPendingRemoval(clean, RuleType.KEYWORD)
        AppLogger.i(LogCategory.RULES, TAG, "Removed custom keyword via Partner TOTP")
        return RuleOperationResult.Success("Partner verified: Keyword '$clean' removed.")
    }

    /**
     * Starts a 24-hour cooldown delay before a custom domain or keyword can be removed.
     */
    @Synchronized
    fun requestCooldownRemoval(item: String, type: RuleType): RuleOperationResult {
        val cleanItem = if (type == RuleType.DOMAIN) {
            normalizeDomainInput(item).ifEmpty { item.lowercase().trim() }
        } else {
            item.lowercase().trim()
        }
        val key = pendingKey(type.name, cleanItem)
        val nowElapsed = SystemClock.elapsedRealtime()
        val nowWall = System.currentTimeMillis()
        val removals = getPendingRemovalsMap().toMutableMap()

        if (removals.containsKey(key)) {
            val existing = removals[key]!!
            val (remaining, updated) = updateRemainingTime(existing)
            removals[key] = updated
            savePendingRemovalsMap(removals)
            refreshPendingRemovals()
            return RuleOperationResult.CooldownStarted(cleanItem, remaining)
        }

        val duration = COOLDOWN_DURATION_MS
        val newRecord = PendingRemovalRecord(
            item = cleanItem,
            type = type.name,
            requestedAtElapsed = nowElapsed,
            requestedAtWall = nowWall,
            lastCheckedElapsed = nowElapsed,
            lastCheckedWall = nowWall,
            remainingMs = duration,
            durationMs = duration
        )
        removals[key] = newRecord
        savePendingRemovalsMap(removals)
        refreshPendingRemovals()

        Log.i(TAG, "Started 24-hour tamper-proof cooldown removal for $type")
        AppLogger.i(LogCategory.RULES, TAG, "Started 24h cooldown removal for $type rule")
        return RuleOperationResult.CooldownStarted(cleanItem, duration)
    }

    /**
     * Confirms and finalizes removal after the 24-hour cooldown has completely expired.
     */
    @Synchronized
    fun finalizeCooldownRemoval(item: String, type: RuleType? = null): RuleOperationResult {
        val removals = getPendingRemovalsMap().toMutableMap()
        val key = resolvePendingKey(removals, item, type)
            ?: return RuleOperationResult.InvalidInput("No active cooldown found for '$item'.")
        val record = removals[key]!!

        val (remaining, updated) = updateRemainingTime(record)
        if (remaining > 0) {
            removals[key] = updated
            savePendingRemovalsMap(removals)
            refreshPendingRemovals()
            return RuleOperationResult.CooldownStarted(record.item, remaining)
        }

        if (record.type == RuleType.DOMAIN.name) {
            executeDomainRemoval(record.item)
        } else {
            executeKeywordRemoval(record.item)
        }

        removals.remove(key)
        savePendingRemovalsMap(removals)
        refreshPendingRemovals()

        Log.i(TAG, "Finalized cooldown removal for ${record.type}")
        AppLogger.i(LogCategory.RULES, TAG, "Finalized 24h cooldown removal for ${record.type} rule")
        return RuleOperationResult.Success("Cooldown expired: '${record.item}' has been removed.")
    }

    /**
     * Cancels a pending 24-hour cooldown removal request, keeping the shield intact.
     */
    @Synchronized
    fun cancelPendingRemoval(item: String, type: RuleType? = null) {
        val removals = getPendingRemovalsMap().toMutableMap()
        val key = resolvePendingKey(removals, item, type) ?: return
        if (removals.remove(key) != null) {
            savePendingRemovalsMap(removals)
            refreshPendingRemovals()
            Log.i(TAG, "Cancelled pending cooldown removal")
            AppLogger.i(LogCategory.RULES, TAG, "Cancelled pending cooldown removal")
        }
    }

    @Synchronized
    fun refreshPendingRemovals() {
        val map = getPendingRemovalsMap().toMutableMap()
        var changed = false
        val list = map.values.map { record ->
            val key = pendingKey(record.type, record.item)
            val (remaining, updated) = updateRemainingTime(record)
            if (updated.remainingMs != record.remainingMs || updated.lastCheckedElapsed != record.lastCheckedElapsed) {
                map[key] = updated
                changed = true
            }
            PendingRemovalItem(
                item = record.item,
                type = record.type,
                requestedAtRealtime = record.requestedAtElapsed,
                durationMs = record.durationMs,
                remainingMs = remaining,
                isReady = remaining <= 0L
            )
        }
        if (changed) {
            savePendingRemovalsMap(map)
        }
        _pendingRemovals.value = list
    }

    private fun pendingKey(typeName: String, item: String): String = "$typeName:$item"

    private fun resolvePendingKey(
        removals: Map<String, PendingRemovalRecord>,
        item: String,
        type: RuleType?
    ): String? {
        if (type != null) {
            val clean = if (type == RuleType.DOMAIN) {
                normalizeDomainInput(item).ifEmpty { item.lowercase().trim() }
            } else {
                item.lowercase().trim()
            }
            val exactKey = pendingKey(type.name, clean)
            if (removals.containsKey(exactKey)) return exactKey
            val rawKey = pendingKey(type.name, item)
            if (removals.containsKey(rawKey)) return rawKey
            return null
        }

        val normalizedDomain = normalizeDomainInput(item).ifEmpty { item.lowercase().trim() }
        val candidates = listOf(
            pendingKey(RuleType.DOMAIN.name, normalizedDomain),
            pendingKey(RuleType.DOMAIN.name, item),
            pendingKey(RuleType.KEYWORD.name, item.lowercase().trim()),
            pendingKey(RuleType.KEYWORD.name, item),
            item
        )
        for (candidate in candidates) {
            if (removals.containsKey(candidate)) return candidate
        }
        return removals.entries.firstOrNull { it.value.item == item }?.key
    }

    private fun executeDomainRemoval(domain: String) {
        val current = _customDomains.value.toMutableSet()
        current.remove(domain)
        prefs.edit().putStringSet(KEY_CUSTOM_DOMAINS, current).apply()
        _customDomains.value = current.toSet()
        blocklistMatcher.setCustomBlockedDomains(current)
    }

    private fun executeKeywordRemoval(keyword: String) {
        val current = _customKeywords.value.toMutableSet()
        current.remove(keyword)
        prefs.edit().putStringSet(KEY_CUSTOM_KEYWORDS, current).apply()
        _customKeywords.value = current.toSet()
        nsfwContentDetector.setCustomKeywords(current)
    }

    /**
     * Accurately updates elapsed cooldown progress across device reboots and deep sleep.
     * Prevents time tampering by using monotonic hardware clock during uptime and
     * validating wall-clock jumps if a reboot occurred.
     */
    private fun updateRemainingTime(record: PendingRemovalRecord): Pair<Long, PendingRemovalRecord> {
        val nowElapsed = SystemClock.elapsedRealtime()
        val nowWall = System.currentTimeMillis()

        var remaining = record.remainingMs

        if (nowElapsed < record.lastCheckedElapsed) {
            // Hardware clock reset detected: phone was rebooted
            val deltaWall = nowWall - record.lastCheckedWall
            if (deltaWall in 1..MAX_SANE_WALL_CLOCK_JUMP_MS) {
                remaining = (remaining - deltaWall).coerceAtLeast(0L)
                Log.i(TAG, "Reboot detected for ${record.type} cooldown. Credited $deltaWall ms of offline time.")
            } else if (deltaWall < 0) {
                // System clock rolled backward! Zero credit.
                Log.w(TAG, "System clock rollback detected for ${record.type} cooldown. Zero time credited.")
            }
        } else {
            // Standard monotonic clock progression without reboot
            val deltaElapsed = nowElapsed - record.lastCheckedElapsed
            remaining = (remaining - deltaElapsed).coerceAtLeast(0L)
        }

        val updatedRecord = record.copy(
            lastCheckedElapsed = nowElapsed,
            lastCheckedWall = nowWall,
            remainingMs = remaining
        )
        return Pair(remaining, updatedRecord)
    }

    private fun getPendingRemovalsMap(): Map<String, PendingRemovalRecord> {
        val rawJson = prefs.getString(KEY_PENDING_REMOVALS, "{}") ?: "{}"
        if (rawJson == "{}" || rawJson.isBlank()) return emptyMap()

        val storedSig = prefs.getString(KEY_PENDING_REMOVALS_SIG, null)
        val signatureValid = storedSig != null &&
            tamperLockManager.verifySignedData(HMAC_DOMAIN_PENDING_REMOVALS, rawJson, storedSig)

        val result = mutableMapOf<String, PendingRemovalRecord>()
        var needsResign = false
        try {
            val root = JSONObject(rawJson)
            val keys = root.keys()
            val nowElapsed = SystemClock.elapsedRealtime()
            val nowWall = System.currentTimeMillis()

            while (keys.hasNext()) {
                val rawKey = keys.next()
                val obj = root.getJSONObject(rawKey)
                val item = obj.getString("item")
                val type = obj.getString("type")
                val canonicalKey = pendingKey(type, item)
                if (rawKey != canonicalKey) {
                    needsResign = true
                }
                val durationMs = obj.optLong("durationMs", COOLDOWN_DURATION_MS)
                    .coerceAtLeast(COOLDOWN_DURATION_MS)

                // Backward-compatible fallback reading
                val reqElapsed = obj.optLong("requestedAtElapsed", obj.optLong("requestedAt", nowElapsed))
                val reqWall = obj.optLong("requestedAtWall", nowWall)
                val lastElapsed = if (signatureValid) {
                    obj.optLong("lastCheckedElapsed", reqElapsed)
                } else {
                    nowElapsed
                }
                val lastWall = if (signatureValid) {
                    obj.optLong("lastCheckedWall", reqWall)
                } else {
                    nowWall
                }
                val remMs = if (signatureValid) {
                    obj.optLong("remainingMs", durationMs).coerceIn(0L, durationMs)
                } else {
                    // Tampered or unsigned pending removal state cannot fast-forward cooldown
                    needsResign = true
                    durationMs
                }

                result[canonicalKey] = PendingRemovalRecord(
                    item = item,
                    type = type,
                    requestedAtElapsed = reqElapsed,
                    requestedAtWall = reqWall,
                    lastCheckedElapsed = lastElapsed,
                    lastCheckedWall = lastWall,
                    remainingMs = remMs,
                    durationMs = durationMs
                )
            }

            if (!signatureValid && result.isNotEmpty()) {
                Log.w(TAG, "Pending removals signature missing/invalid; reset cooldown timers safely.")
                AppLogger.w(LogCategory.SECURITY, TAG, "Pending removals HMAC check failed; reset cooldown timers")
                savePendingRemovalsMap(result)
            } else if (needsResign && result.isNotEmpty()) {
                savePendingRemovalsMap(result)
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error parsing pending removals JSON", e)
            AppLogger.e(LogCategory.RULES, TAG, "Failed parsing pending removals JSON", e)
        }
        return result
    }

    private fun savePendingRemovalsMap(map: Map<String, PendingRemovalRecord>) {
        try {
            val root = JSONObject()
            for ((_, record) in map) {
                val canonicalKey = pendingKey(record.type, record.item)
                val obj = JSONObject().apply {
                    put("item", record.item)
                    put("type", record.type)
                    put("requestedAtElapsed", record.requestedAtElapsed)
                    put("requestedAtWall", record.requestedAtWall)
                    put("lastCheckedElapsed", record.lastCheckedElapsed)
                    put("lastCheckedWall", record.lastCheckedWall)
                    put("remainingMs", record.remainingMs)
                    put("durationMs", record.durationMs)
                    // Legacy field compatibility
                    put("requestedAt", record.requestedAtElapsed)
                }
                root.put(canonicalKey, obj)
            }
            val jsonStr = root.toString()
            val sig = tamperLockManager.signData(HMAC_DOMAIN_PENDING_REMOVALS, jsonStr)
            prefs.edit()
                .putString(KEY_PENDING_REMOVALS, jsonStr)
                .putString(KEY_PENDING_REMOVALS_SIG, sig)
                .apply()
        } catch (e: Exception) {
            Log.e(TAG, "Error saving pending removals JSON", e)
            AppLogger.e(LogCategory.RULES, TAG, "Failed saving pending removals JSON", e)
        }
    }

    private fun loadPendingRemovals() {
        refreshPendingRemovals()
    }

    companion object {
        private const val TAG = "CustomShieldRuleManager"
        private const val PREFS_NAME = "zevblock_custom_rules_prefs"
        private const val KEY_CUSTOM_DOMAINS = "custom_domains_set"
        private const val KEY_CUSTOM_KEYWORDS = "custom_keywords_set"
        private const val KEY_PENDING_REMOVALS = "pending_removals_json"
        private const val KEY_PENDING_REMOVALS_SIG = "pending_removals_sig"
        private const val HMAC_DOMAIN_PENDING_REMOVALS = "CUSTOM_PENDING_REMOVALS"
        private val DOMAIN_HOST_REGEX = Regex("^[a-z0-9.-]+$")

        // 24 Hours in Milliseconds
        const val COOLDOWN_DURATION_MS = 24 * 60 * 60 * 1000L
        private const val MAX_SANE_WALL_CLOCK_JUMP_MS = 7 * 24 * 3600 * 1000L // 7 days
    }
}

enum class RuleType {
    DOMAIN,
    KEYWORD
}

data class PendingRemovalRecord(
    val item: String,
    val type: String,
    val requestedAtElapsed: Long,
    val requestedAtWall: Long,
    val lastCheckedElapsed: Long,
    val lastCheckedWall: Long,
    val remainingMs: Long,
    val durationMs: Long
) {
    val requestedAt: Long get() = requestedAtElapsed
}

data class PendingRemovalItem(
    val item: String,
    val type: String,
    val requestedAtRealtime: Long,
    val durationMs: Long,
    val remainingMs: Long,
    val isReady: Boolean
)

sealed class RuleOperationResult {
    data class Success(val message: String) : RuleOperationResult()
    data class AlreadyExists(val message: String) : RuleOperationResult()
    data class ProtectedBySystem(val message: String) : RuleOperationResult()
    data class InvalidInput(val message: String) : RuleOperationResult()
    data class CooldownStarted(val item: String, val remainingMs: Long) : RuleOperationResult()
    data class TotpFailed(val message: String) : RuleOperationResult()
}
