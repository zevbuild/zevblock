package com.zevbuild.zevblock.core.dns

import android.util.Log
import java.util.concurrent.ConcurrentHashMap

/**
 * SafeSearch VIP IP Rewriter:
 * Intercepts DNS queries targeting major search engines and forces their resolution
 * to strict SafeSearch VIP addresses at the network level.
 */
class SafeSearchManager {

    companion object {
        private const val TAG = "SafeSearchManager"

        private val GOOGLE_COUNTRY_SECOND_LEVELS = setOf("co", "com", "net", "org", "gov", "ac")
        private val GOOGLE_SEARCH_SUBDOMAINS = setOf("www", "images", "encrypted", "m")
        private val YAHOO_SAFE_PREFIX_PATTERN = Regex("^[a-z0-9-]{1,16}$")

        // Google SafeSearch VIP
        const val GOOGLE_SAFESEARCH_IPV4 = "216.239.38.120" // forcesafesearch.google.com
        const val GOOGLE_SAFESEARCH_IPV6 = "2001:4860:4806::78"

        // YouTube Restricted Mode VIP
        const val YOUTUBE_RESTRICTED_STRICT_IPV4 = "216.239.38.119" // restrict.youtube.com
        const val YOUTUBE_RESTRICTED_MODERATE_IPV4 = "216.239.38.120"
        const val YOUTUBE_RESTRICTED_IPV6 = "2001:4860:4806::77"

        // Bing Strict SafeSearch VIP
        const val BING_STRICT_IPV4 = "204.79.197.220" // strict.bing.com
        const val BING_STRICT_IPV6 = "2620:1ec:c11::200"

        // DuckDuckGo SafeSearch VIP
        const val DUCKDUCKGO_SAFE_CNAME = "safe.duckduckgo.com"
        const val DUCKDUCKGO_SAFE_IPV4 = "52.142.124.215"

        // Yahoo SafeSearch VIP
        const val YAHOO_SAFE_CNAME = "safe.search.yahoo.com"

        // Brave SafeSearch
        const val BRAVE_SAFE_CNAME = "safe.brave.com"

        // Qwant SafeSearch
        const val QWANT_SAFE_CNAME = "safe.qwant.com"
    }

    private data class CachedVipEntry(
        val ipv4: String? = null,
        val ipv6: String? = null,
        val ipv4ExpiresAtMs: Long = 0L,
        val ipv6ExpiresAtMs: Long = 0L
    )

    private val dynamicVipCache = ConcurrentHashMap<String, CachedVipEntry>()

    var isEnabled: Boolean = true

    /**
     * Caches a resolved IPv4 or IPv6 address for a SafeSearch CNAME target.
     */
    fun cacheResolvedVip(
        cnameTarget: String,
        ipv4: String? = null,
        ipv6: String? = null,
        ttlSeconds: Int = 300
    ) {
        val key = cnameTarget.lowercase().trimEnd('.')
        val ttlMs = ttlSeconds.coerceIn(30, 3600) * 1000L
        val now = System.currentTimeMillis()
        dynamicVipCache.compute(key) { _, existing ->
            val current = existing ?: CachedVipEntry()
            current.copy(
                ipv4 = ipv4 ?: current.ipv4,
                ipv6 = ipv6 ?: current.ipv6,
                ipv4ExpiresAtMs = if (ipv4 != null) now + ttlMs else current.ipv4ExpiresAtMs,
                ipv6ExpiresAtMs = if (ipv6 != null) now + ttlMs else current.ipv6ExpiresAtMs
            )
        }
    }

    fun getCachedVip(cnameTarget: String, recordType: Int): String? {
        val key = cnameTarget.lowercase().trimEnd('.')
        val entry = dynamicVipCache[key] ?: return null
        val now = System.currentTimeMillis()
        return when (recordType) {
            DnsRecordType.A -> if (entry.ipv4 != null && now < entry.ipv4ExpiresAtMs) entry.ipv4 else null
            DnsRecordType.AAAA -> if (entry.ipv6 != null && now < entry.ipv6ExpiresAtMs) entry.ipv6 else null
            else -> null
        }
    }

    /**
     * Returns the SafeSearch CNAME target if [rawDomain] maps to a CNAME-backed SafeSearch engine
     * (DuckDuckGo, Yahoo, Brave, Qwant), or null otherwise.
     */
    fun getCnameTargetForDomain(rawDomain: String): String? {
        if (!isEnabled) return null
        val domain = rawDomain.lowercase().trimEnd('.')
        return when {
            isDuckDuckGoDomain(domain) -> DUCKDUCKGO_SAFE_CNAME
            isYahooSearchDomain(domain) -> YAHOO_SAFE_CNAME
            isBraveSearchDomain(domain) -> BRAVE_SAFE_CNAME
            isQwantDomain(domain) -> QWANT_SAFE_CNAME
            else -> null
        }
    }

    /**
     * Checks if the incoming query domain targets a search engine with SafeSearch support.
     * If matched, returns a synthesized DNS response; otherwise returns null.
     * For all matched engines, unsupported record types (including HTTPS/SVCB and unresolvable AAAA)
     * return NODATA instead of null so unfiltered upstream answers never leak.
     */
    fun rewriteDns(query: ParsedDnsQuery): ByteArray? {
        if (!isEnabled) return null

        val domain = query.question.name.lowercase().trimEnd('.')
        val qType = query.question.qType

        // 1. Google SafeSearch VIP
        if (isGoogleSearchDomain(domain)) {
            Log.i(TAG, "SafeSearch Intercept: Google VIP ($GOOGLE_SAFESEARCH_IPV4)")
            return when (qType) {
                DnsRecordType.A -> DnsPacketBuilder.buildAResponse(query, GOOGLE_SAFESEARCH_IPV4)
                DnsRecordType.AAAA -> DnsPacketBuilder.buildAaaaResponse(query, GOOGLE_SAFESEARCH_IPV6)
                DnsRecordType.CNAME -> DnsPacketBuilder.buildCnameResponse(query, "forcesafesearch.google.com")
                else -> DnsPacketBuilder.buildNoDataResponse(query)
            }
        }

        // 2. YouTube Restricted Mode
        if (isYouTubeDomain(domain)) {
            Log.i(TAG, "SafeSearch Intercept: YouTube Restricted VIP ($YOUTUBE_RESTRICTED_STRICT_IPV4)")
            return when (qType) {
                DnsRecordType.A -> DnsPacketBuilder.buildAResponse(query, YOUTUBE_RESTRICTED_STRICT_IPV4)
                DnsRecordType.AAAA -> DnsPacketBuilder.buildAaaaResponse(query, YOUTUBE_RESTRICTED_IPV6)
                DnsRecordType.CNAME -> DnsPacketBuilder.buildCnameResponse(query, "restrict.youtube.com")
                else -> DnsPacketBuilder.buildNoDataResponse(query)
            }
        }

        // 3. Bing Strict SafeSearch
        if (isBingDomain(domain)) {
            Log.i(TAG, "SafeSearch Intercept: Bing Strict VIP ($BING_STRICT_IPV4)")
            return when (qType) {
                DnsRecordType.A -> DnsPacketBuilder.buildAResponse(query, BING_STRICT_IPV4)
                DnsRecordType.AAAA -> DnsPacketBuilder.buildAaaaResponse(query, BING_STRICT_IPV6)
                DnsRecordType.CNAME -> DnsPacketBuilder.buildCnameResponse(query, "strict.bing.com")
                else -> DnsPacketBuilder.buildNoDataResponse(query)
            }
        }

        // 4. DuckDuckGo SafeSearch
        if (isDuckDuckGoDomain(domain)) {
            Log.i(TAG, "SafeSearch Intercept: DuckDuckGo Safe ($DUCKDUCKGO_SAFE_CNAME)")
            return when (qType) {
                DnsRecordType.A -> {
                    val vip = getCachedVip(DUCKDUCKGO_SAFE_CNAME, DnsRecordType.A) ?: DUCKDUCKGO_SAFE_IPV4
                    DnsPacketBuilder.buildCnameWithAResponse(query, DUCKDUCKGO_SAFE_CNAME, vip)
                }
                DnsRecordType.AAAA -> {
                    val vip6 = getCachedVip(DUCKDUCKGO_SAFE_CNAME, DnsRecordType.AAAA)
                    if (vip6 != null) {
                        DnsPacketBuilder.buildCnameWithAaaaResponse(query, DUCKDUCKGO_SAFE_CNAME, vip6)
                    } else {
                        DnsPacketBuilder.buildNoDataResponse(query)
                    }
                }
                DnsRecordType.CNAME -> DnsPacketBuilder.buildCnameResponse(query, DUCKDUCKGO_SAFE_CNAME)
                else -> DnsPacketBuilder.buildNoDataResponse(query)
            }
        }

        // 5. Yahoo SafeSearch
        if (isYahooSearchDomain(domain)) {
            Log.i(TAG, "SafeSearch Intercept: Yahoo SafeSearch ($YAHOO_SAFE_CNAME)")
            return rewriteCnameBackedSafeSearch(query, YAHOO_SAFE_CNAME)
        }

        // 6. Brave SafeSearch
        if (isBraveSearchDomain(domain)) {
            Log.i(TAG, "SafeSearch Intercept: Brave Safe ($BRAVE_SAFE_CNAME)")
            return rewriteCnameBackedSafeSearch(query, BRAVE_SAFE_CNAME)
        }

        // 7. Qwant SafeSearch
        if (isQwantDomain(domain)) {
            Log.i(TAG, "SafeSearch Intercept: Qwant Safe ($QWANT_SAFE_CNAME)")
            return rewriteCnameBackedSafeSearch(query, QWANT_SAFE_CNAME)
        }

        return null
    }

    private fun rewriteCnameBackedSafeSearch(query: ParsedDnsQuery, safeCname: String): ByteArray {
        return when (query.question.qType) {
            DnsRecordType.A -> {
                val vip4 = getCachedVip(safeCname, DnsRecordType.A)
                if (vip4 != null) {
                    DnsPacketBuilder.buildCnameWithAResponse(query, safeCname, vip4)
                } else {
                    DnsPacketBuilder.buildNoDataResponse(query)
                }
            }
            DnsRecordType.AAAA -> {
                val vip6 = getCachedVip(safeCname, DnsRecordType.AAAA)
                if (vip6 != null) {
                    DnsPacketBuilder.buildCnameWithAaaaResponse(query, safeCname, vip6)
                } else {
                    DnsPacketBuilder.buildNoDataResponse(query)
                }
            }
            DnsRecordType.CNAME -> DnsPacketBuilder.buildCnameResponse(query, safeCname)
            else -> DnsPacketBuilder.buildNoDataResponse(query)
        }
    }

    /**
     * Evaluates whether a domain is targeted by SafeSearch VIP rewriting and
     * returns a human-readable destination description, or null if not targeted.
     */
    fun describeMatch(rawDomain: String): String? {
        if (!isEnabled) return null
        val domain = rawDomain.lowercase().trimEnd('.')
        return when {
            isGoogleSearchDomain(domain) -> "$GOOGLE_SAFESEARCH_IPV4 (Google SafeSearch VIP)"
            isYouTubeDomain(domain) -> "$YOUTUBE_RESTRICTED_STRICT_IPV4 (YouTube Restricted VIP)"
            isBingDomain(domain) -> "$BING_STRICT_IPV4 (Bing Strict VIP)"
            isDuckDuckGoDomain(domain) -> "$DUCKDUCKGO_SAFE_CNAME (DuckDuckGo Safe VIP)"
            isYahooSearchDomain(domain) -> "$YAHOO_SAFE_CNAME (Yahoo SafeSearch VIP)"
            isBraveSearchDomain(domain) -> "$BRAVE_SAFE_CNAME (Brave SafeSearch VIP)"
            isQwantDomain(domain) -> "$QWANT_SAFE_CNAME (Qwant SafeSearch VIP)"
            else -> null
        }
    }

    /**
     * Determines whether the domain is an active Google search domain (e.g. www.google.com, google.ca, images.google.com, etc.)
     */
    fun isGoogleSearchDomain(domain: String): Boolean {
        val normalized = domain.lowercase().trimEnd('.')
        val labels = normalized.split('.')
        val hostLabels = if (labels.firstOrNull() in GOOGLE_SEARCH_SUBDOMAINS) labels.drop(1) else labels

        if (hostLabels.firstOrNull() != "google") return false

        // Accept google.com, google.ca, and common two-level country domains
        // such as google.co.uk. Require an exact label count so names like
        // google.com.evil.test cannot inherit SafeSearch rewriting.
        if (hostLabels.size == 2) {
            val tld = hostLabels[1]
            return tld == "com" || tld.length == 2
        }

        if (hostLabels.size == 3) {
            val secondLevel = hostLabels[1]
            val countryCode = hostLabels[2]
            return secondLevel in GOOGLE_COUNTRY_SECOND_LEVELS && countryCode.length == 2
        }

        return false
    }

    fun isYouTubeDomain(domain: String): Boolean {
        val clean = domain.lowercase().trimEnd('.')
        return clean == "youtube.com" ||
                clean == "www.youtube.com" ||
                clean == "m.youtube.com" ||
                clean == "music.youtube.com" ||
                clean == "youtubei.googleapis.com" ||
                clean == "youtube-nocookie.com" ||
                clean == "www.youtube-nocookie.com" ||
                clean == "m.youtube-nocookie.com" ||
                clean == "youtu.be" ||
                clean == "www.youtu.be"
    }

    fun isBingDomain(domain: String): Boolean {
        val clean = domain.lowercase().trimEnd('.')
        return clean == "bing.com" ||
                clean == "www.bing.com" ||
                clean == "cn.bing.com" ||
                clean == "www2.bing.com"
    }

    fun isDuckDuckGoDomain(domain: String): Boolean {
        val clean = domain.lowercase().trimEnd('.')
        return clean == "duckduckgo.com" ||
                clean == "www.duckduckgo.com" ||
                clean == "html.duckduckgo.com" ||
                clean == "lite.duckduckgo.com" ||
                clean == "start.duckduckgo.com" ||
                clean == "duck.com" ||
                clean == "www.duck.com"
    }

    fun isYahooSearchDomain(domain: String): Boolean {
        val clean = domain.lowercase().trimEnd('.')
        if (clean == "search.yahoo.com" || clean == "search.yahoo.co.jp" || clean == "search.yahoo.co.uk") {
            return true
        }
        if (clean.endsWith(".search.yahoo.com")) {
            val prefix = clean.removeSuffix(".search.yahoo.com")
            return prefix != "safe" && YAHOO_SAFE_PREFIX_PATTERN.matches(prefix)
        }
        return false
    }

    fun isBraveSearchDomain(domain: String): Boolean {
        val clean = domain.lowercase().trimEnd('.')
        return clean == "search.brave.com"
    }

    fun isQwantDomain(domain: String): Boolean {
        val clean = domain.lowercase().trimEnd('.')
        return clean == "qwant.com" ||
                clean == "www.qwant.com" ||
                clean == "lite.qwant.com"
    }
}
