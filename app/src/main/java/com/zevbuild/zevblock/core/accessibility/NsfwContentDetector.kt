package com.zevbuild.zevblock.core.accessibility

import java.net.URLDecoder
import java.util.concurrent.ConcurrentHashMap

/**
 * NsfwContentDetector:
 * Analyzes browser address bar URLs, search queries, and window titles to identify
 * explicit, adult, or bypassing content.
 */
class NsfwContentDetector {

    // Keywords mapped to classifications
    private val nsfwKeywords = listOf(
        // Primary explicit terms & acts
        "porn", "porno", "pornhub", "pornography", "pornographic", "xxx", "sex", "nude", "naked", "erotic", "nsfw",
        "hentai", "camgirl", "chaturbate", "onlyfans", "fansly", "redtube", "youporn",
        "xvideos", "xnxx", "xhamster", "brazzers", "playboy", "penthouse",
        "blowjob", "handjob", "masturbat", "orgasm", "gangbang", "fetish",
        "incest", "deepthroat", "boobs", "tits", "pussy", "vagina", "dick",
        "cock", "milf", "ebony", "threesome", "stripchat", "bongacams",
        "camsoda", "myfreecams", "livejasmin", "flirt4free", "spankbang",
        "eporner", "beeg", "hqporner", "tnaflix", "thumbzilla",
        "creampie", "bukkake", "cumshot", "squirt", "facial", "anal",
        "bdsm", "bondage", "shemale", "transsexual", "ladyboy",
        "rule34", "e621", "gelbooru", "danbooru", "nhentai", "hanime",
        "erome", "fapello", "thothub", "coomer", "kemono",
        "dildo", "vibrator", "fleshlight", "hardcore", "softcore",
        "voyeur", "peeping", "upskirt", "cuckold", "interracial",
        "stepmom", "stepdaughter", "stepsister", "stepbrother",

        // Multilingual & Global Variations (Spanish, Portuguese, French, German)
        "sexo", "puta", "fodendo", "chupada", "erotik", "fetiche", "novinha",
        "safada", "fellation", "salope", "jouissance", "sexe",

        // Subreddit NSFW triggers
        "r/nsfw", "r/gonewild", "r/porn", "r/realgirls", "r/rule34",
        "r/hentai", "r/holdthemoan", "r/breeding", "r/cumsluts", "r/milf",

        // Leetspeak & bypass variations
        "p0rn", "pr0n", "s3x", "nvd3", "b00bs", "c0ck", "d1ck",

        // Search bypass keywords
        "unblock porn", "bypass vpn", "porn proxy", "adult vpn", "watch porn free",
        "free porn", "sex video", "nude pics", "leaked nudes"
    )

    private val explicitTlds = listOf(
        ".xxx", ".adult", ".porn", ".sex", ".sexy", ".cam", ".tube"
    )

    private val explicitPathSegments = listOf(
        "/porn/", "/xxx/", "/hentai/", "/nsfw/", "/adult/", "/erotic/", "/cams/", "/webcam/"
    )

    private val customKeywords = HashSet<String>()
    private val customKeywordRegexCache = ConcurrentHashMap<String, Regex>()

    private val explicitTldHostRegex = Regex(
        """(?i)(?:^|[\s=+]|://)[a-z0-9-]+(?:\.[a-z0-9-]+)*(\.(?:xxx|adult|porn|sex|sexy|cam|tube))(?=$|[/:\?#&\s"'(),;])"""
    )

    // Stem prefixes that intentionally match inflections (e.g., masturbate/masturbation, freeporn)
    private val prefixStemKeywords = setOf("masturbat")

    private val precompiledRegexes: Map<String, Regex> by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        nsfwKeywords
            .filter { it != "porn" && it != "porno" }
            .associateWith { kw ->
                if (kw in prefixStemKeywords) {
                    Regex("""(?i)(^|[^a-z0-9])${Regex.escape(kw)}""")
                } else {
                    Regex("""(?i)(^|[^a-z0-9])${Regex.escape(kw)}([^a-z0-9]|$)""")
                }
            }
    }

    var isEnabled: Boolean = true

    companion object {
        val shared: NsfwContentDetector by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
            NsfwContentDetector()
        }
    }

    fun setCustomKeywords(keywords: Collection<String>) {
        synchronized(customKeywords) {
            customKeywords.clear()
            customKeywordRegexCache.clear()
            for (kw in keywords) {
                val clean = kw.lowercase().trim()
                if (clean.length >= 2) {
                    customKeywords.add(clean)
                }
            }
        }
    }

    fun getCustomKeywords(): Set<String> {
        return synchronized(customKeywords) { customKeywords.toSet() }
    }

    fun isBuiltInKeyword(candidate: String): Boolean {
        val clean = candidate.lowercase().trim()
        return nsfwKeywords.contains(clean) || explicitTlds.contains(clean) || explicitPathSegments.contains(clean)
    }

    /**
     * Inspects a candidate string (URL, domain, or search query text).
     */
    fun analyze(candidate: String): NsfwDetectionResult {
        if (!isEnabled || candidate.isBlank()) {
            return NsfwDetectionResult(isNsfw = false, matchedTerm = null, category = "None", original = candidate)
        }

        val decoded = tryDecode(candidate).lowercase().trim()

        // 1. Check Explicit TLDs at real hostname/TLD boundaries (avoid matching cambridge.org, camera.com, etc.)
        val matchedTld = matchExplicitTld(decoded)
        if (matchedTld != null) {
            return NsfwDetectionResult(
                isNsfw = true,
                matchedTerm = matchedTld,
                category = "Explicit TLD",
                original = candidate
            )
        }

        // 2. Check Explicit URL Path Segments
        for (path in explicitPathSegments) {
            if (decoded.contains(path)) {
                return NsfwDetectionResult(
                    isNsfw = true,
                    matchedTerm = path,
                    category = "Explicit URL Path",
                    original = candidate
                )
            }
        }

        // 3. Extract and inspect search queries (e.g. ?q=..., &query=...)
        val extractedQuery = extractSearchQuery(decoded)
        val textToInspect = extractedQuery ?: decoded

        // 4. Word boundary and pattern matching against HARDCODED adult keywords (immutable baseline)
        for (keyword in nsfwKeywords) {
            if (containsWordOrPattern(textToInspect, keyword)) {
                return NsfwDetectionResult(
                    isNsfw = true,
                    matchedTerm = keyword,
                    category = if (extractedQuery != null) "Explicit Search Query" else "NSFW Keyword in URL",
                    original = candidate
                )
            }
        }

        // 5. Check Custom User Blocked Keywords
        val matchedCustom = synchronized(customKeywords) {
            customKeywords.firstOrNull { containsWordOrPattern(textToInspect, it) }
        }
        if (matchedCustom != null) {
            return NsfwDetectionResult(
                isNsfw = true,
                matchedTerm = matchedCustom,
                category = "Custom Blocked Keyword",
                original = candidate
            )
        }

        return NsfwDetectionResult(isNsfw = false, matchedTerm = null, category = "Clean", original = candidate)
    }

    private fun matchExplicitTld(decoded: String): String? {
        // Check URL authority directly if scheme is present
        val schemeIdx = decoded.indexOf("://")
        if (schemeIdx != -1) {
            val afterScheme = decoded.substring(schemeIdx + 3)
            val endAuth = afterScheme.indexOfAny(charArrayOf('/', '?', '#', ' '))
            var host = if (endAuth == -1) afterScheme else afterScheme.substring(0, endAuth)
            val atIdx = host.lastIndexOf('@')
            if (atIdx != -1) host = host.substring(atIdx + 1)
            val colonIdx = host.indexOf(':')
            if (colonIdx != -1) host = host.substring(0, colonIdx)
            host = host.trimEnd('.')
            for (tld in explicitTlds) {
                if (host.endsWith(tld) && host.length > tld.length) {
                    return tld
                }
            }
        }

        // Also catch domain tokens in plain hostnames, search queries, or text
        val match = explicitTldHostRegex.find(decoded)
        return match?.groupValues?.getOrNull(1)
    }

    private fun containsWordOrPattern(text: String, keyword: String): Boolean {
        // Fast direct check
        if (!text.contains(keyword)) return false

        // Terms like "porn" or "porno" have no benign English usage and should match compound terms (e.g. pornhub, freeporn)
        if (keyword == "porn" || keyword == "porno") {
            return true
        }

        val regex = precompiledRegexes[keyword]
            ?: customKeywordRegexCache.computeIfAbsent(keyword) {
                Regex("""(?i)(^|[^a-z0-9])${Regex.escape(it)}([^a-z0-9]|$)""")
            }
        return regex.containsMatchIn(text)
    }

    private fun extractSearchQuery(url: String): String? {
        val queryParamTriggers = listOf(
            "?q=", "&q=",
            "?query=", "&query=",
            "?search_query=", "&search_query=",
            "?search=", "&search=",
            "?k=", "&k=",
            "?keyword=", "&keyword=",
            "?p=", "&p=",
            "?term=", "&term=",
            "?w=", "&w=",
            "?keywords=", "&keywords="
        )
        for (trigger in queryParamTriggers) {
            val idx = url.indexOf(trigger)
            if (idx != -1) {
                val start = idx + trigger.length
                val end = url.indexOf('&', start).let { if (it == -1) url.length else it }
                val rawValue = url.substring(start, end)
                return tryDecode(rawValue).replace('+', ' ')
            }
        }
        return null
    }

    private fun tryDecode(text: String): String {
        return try {
            URLDecoder.decode(text, "UTF-8")
        } catch (e: Exception) {
            text
        }
    }
}

data class NsfwDetectionResult(
    val isNsfw: Boolean,
    val matchedTerm: String?,
    val category: String,
    val original: String
)
