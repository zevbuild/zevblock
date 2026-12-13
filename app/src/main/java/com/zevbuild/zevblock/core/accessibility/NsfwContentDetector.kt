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
        "free porn", "sex video", "nude pics", "leaked nudes",

        // Hindi & Hinglish (transliterations & Devanagari)
        "chudai", "chut", "lund", "bhosdike", "gaand", "antarvasna", "kamvasna",
        "desi sex", "desi porn", "hindi sex",
        "सेक्स", "पोर्न", "चुदाई", "चूत", "लंड", "नंगी", "हस्तमैथुन",

        // Arabic
        "سكس", "إباحي", "اباحي", "إباحية", "اباحية", "نيك", "شرموطة", "قحبة", "بورنو",

        // Indonesian & Malay
        "bokep", "bugil", "ngentot", "memek", "kontol", "pepek", "lucah", "mesum", "colmek", "tetek",

        // Turkish
        "sikiş", "sikis", "amcık", "amcik", "yarrak", "sakso", "otuzbir", "orospu",

        // Russian
        "порно", "порнуха", "секс", "сиськи", "пизда", "хуй", "ебля", "минет",
        "мастурбация", "хентай", "эротика", "шлюха",

        // Italian
        "sesso", "pompino", "bocchino", "sborra", "scopata", "inculata",
        "masturbazione", "pornostar", "donne nude"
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
        """(?i)(?:^|[\s=+]|://)([a-z0-9-]+(?:\.[a-z0-9-]+)*)(\.(?:xxx|adult|porn|sex|sexy|cam|tube))(?=$|[/:\?#&\s"'(),;])"""
    )

    private val urlHostPrefixRegex = Regex("""(?i)(?:^|[\s"'()])www\.[a-z0-9-]+""")
    private val xxxTokenRegex = Regex("""(?i)(?<![\p{L}\p{M}\p{N}])xxx(?![\p{L}\p{M}\p{N}])""")
    private val digitBeforeXxxRegex = Regex("""\d[-/:_.\s]+$""")
    private val digitAfterXxxRegex = Regex("""^[-/:_.\s]+\d""")
    private val currencySymbolBeforeRegex = Regex("""[$₹€£¥]\s*$""")
    private val currencySymbolAfterRegex = Regex("""^\s*[$₹€£¥]""")
    private val accountingCueBeforeRegex = Regex(
        """(?i)(?:^|[^\p{L}\p{M}\p{N}])(?:rs\.?|inr|usd|eur|gbp|aud|cad|sgd|aed|jpy|a/c|acct|acc|inv|txn|ref|gst|vat|pan|tin|ssn|otp|pin|id|no|sr|bal|amt|qty|tax|bill|chq|utr|ifsc|iban|swift)[-/:_.\s]+$"""
    )
    private val accountingCueAfterRegex = Regex(
        """(?i)^[-/:_.\s]+(?:rs\.?|inr|usd|eur|gbp|aud|cad|sgd|aed|jpy|acct|acc|inv|txn|ref|gst|vat|only)(?:$|[^\p{L}\p{M}\p{N}])"""
    )

    // Stem prefixes that intentionally match inflections (e.g., masturbate/masturbation, freeporn)
    private val prefixStemKeywords = setOf("masturbat")

    private val precompiledRegexes: Map<String, Regex> by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        nsfwKeywords
            .filter { it != "porn" && it != "porno" }
            .associateWith { kw ->
                if (kw in prefixStemKeywords) {
                    Regex("""(?i)(^|[^\p{L}\p{M}\p{N}])${Regex.escape(kw)}""")
                } else {
                    Regex("""(?i)(^|[^\p{L}\p{M}\p{N}])${Regex.escape(kw)}([^\p{L}\p{M}\p{N}]|$)""")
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
        val isUrlOrSearchQuery = extractedQuery != null || isUrlCandidate(decoded)

        // 4. Word boundary and pattern matching against HARDCODED adult keywords (immutable baseline)
        for (keyword in nsfwKeywords) {
            val matched = if (keyword == "xxx" && !isUrlOrSearchQuery) {
                containsExplicitXxxInPlainText(textToInspect)
            } else {
                containsWordOrPattern(textToInspect, keyword)
            }
            if (matched) {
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

        // Also catch domain tokens in plain hostnames, search queries, or text.
        // Skip purely numeric hosts (e.g. "10.xxx", "2026.xxx") in non-scheme matches so
        // masked numbers like "Ref 10.XXX" are evaluated by plain-text context rules instead.
        for (match in explicitTldHostRegex.findAll(decoded)) {
            val host = match.groupValues.getOrNull(1) ?: continue
            val tld = match.groupValues.getOrNull(2) ?: continue
            if (host.any { it.isLetter() }) {
                return tld
            }
        }
        return null
    }

    private fun isUrlCandidate(decoded: String): Boolean {
        return decoded.contains("://") || urlHostPrefixRegex.containsMatchIn(decoded)
    }

    private fun containsExplicitXxxInPlainText(text: String): Boolean {
        if (!text.contains("xxx")) return false
        for (match in xxxTokenRegex.findAll(text)) {
            val before = text.substring(0, match.range.first)
            val after = text.substring(match.range.last + 1)
            val isBracketed = (before.endsWith("[") && after.startsWith("]")) ||
                (before.endsWith("(") && after.startsWith(")"))
            val isAdjacentToDigit = digitBeforeXxxRegex.containsMatchIn(before) ||
                digitAfterXxxRegex.containsMatchIn(after)
            val isCurrencyOrAccounting = currencySymbolBeforeRegex.containsMatchIn(before) ||
                currencySymbolAfterRegex.containsMatchIn(after) ||
                accountingCueBeforeRegex.containsMatchIn(before) ||
                accountingCueAfterRegex.containsMatchIn(after)
            if (!isBracketed && !isAdjacentToDigit && !isCurrencyOrAccounting) {
                return true
            }
        }
        return false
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
                Regex("""(?i)(^|[^\p{L}\p{M}\p{N}])${Regex.escape(it)}([^\p{L}\p{M}\p{N}]|$)""")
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
