package com.zevbuild.zevblock.core.dns

import android.util.Log
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.util.concurrent.ConcurrentHashMap

/**
 * High-performance in-memory domain blocklist matcher.
 * Efficiently parses and indexes standard StevenBlack hosts files,
 * adblock rules, and provides O(1) exact and hierarchical subdomain matching.
 */
class DomainBlocklistMatcher {

    private val immutableAdultDomains = HashSet<String>(512)
    @Volatile
    private var syncedAdultDomains: Set<String> = emptySet()
    private val trackerAndHostDomains = HashSet<String>(512)
    private val allowedDomains = HashSet<String>()
    private val customRules = HashSet<String>()

    // Synchronize access during list updates
    private val lock = Any()

    init {
        // Pre-populate with initial foundational seeds
        loadDefaultSeedRules()
    }

    /**
     * Atomically replaces the active open-source synced adult domain set.
     * Passing an empty set clears synced adult domains without touching built-in immutable seeds.
     */
    fun replaceSyncedAdultDomains(newSet: Set<String>) {
        if (newSet.isEmpty()) {
            syncedAdultDomains = emptySet()
            return
        }
        val capacity = (newSet.size * 4) / 3 + 1
        val normalized = HashSet<String>(capacity)
        for (raw in newSet) {
            val clean = raw.lowercase().trimEnd('.')
            if (isValidDomain(clean)) {
                normalized.add(clean)
            }
        }
        syncedAdultDomains = normalized
    }

    fun getSyncedAdultRuleCount(): Int = syncedAdultDomains.size

    /**
     * Checks if a domain or any of its parent domain suffixes is blocked.
     * Hierarchy matching ensures that blocking "tracker.com" automatically blocks "ads.us.tracker.com".
     */
    fun isBlocked(rawDomain: String): BlockResult {
        val domain = rawDomain.lowercase().trimEnd('.')

        // 1. Hierarchical Blocklist Suffix Match against IMMUTABLE Adult Seed, CDN, & Synced Adult rules.
        // Adult blocks can NEVER be bypassed, allowlisted, or removed.
        val adultMatch = synchronized(lock) { findMatchingRuleInSet(domain, immutableAdultDomains) }
        if (adultMatch != null) {
            return BlockResult(isBlocked = true, matchedRule = adultMatch, reason = REASON_ADULT_SHIELD)
        }

        val syncedAdultMatch = findMatchingRuleInSet(domain, syncedAdultDomains)
        if (syncedAdultMatch != null) {
            return BlockResult(isBlocked = true, matchedRule = syncedAdultMatch, reason = REASON_OPEN_SOURCE_ADULT)
        }

        // 2. Check Allowlist (Applies cleanly to non-adult trackers, StevenBlack hosts, and custom rules)
        val isAllowed = synchronized(lock) { findMatchingRuleInSet(domain, allowedDomains) != null }
        if (isAllowed) {
            return BlockResult(isBlocked = false, matchedRule = null, reason = "Explicitly allowed")
        }

        // 3. Check Custom User Rules (e.g. custom triggers, gambling, distracting domains)
        val customMatch = synchronized(lock) { findMatchingRuleInSet(domain, customRules) }
        if (customMatch != null) {
            return BlockResult(isBlocked = true, matchedRule = customMatch, reason = "Custom User Blocklist")
        }

        // 4. Check Non-Adult Trackers, Ad Networks, Malware Seeds, & Loaded StevenBlack Hosts
        val trackerMatch = synchronized(lock) { findMatchingRuleInSet(domain, trackerAndHostDomains) }
        if (trackerMatch != null) {
            return BlockResult(isBlocked = true, matchedRule = trackerMatch, reason = "Tracker & Hosts Blocklist")
        }

        return BlockResult(isBlocked = false, matchedRule = null, reason = "Allowed")
    }

    private fun findMatchingRuleInSet(domain: String, set: Set<String>): String? {
        if (set.isEmpty() || domain.isEmpty()) return null
        var current = domain
        while (current.isNotEmpty()) {
            if (set.contains(current)) return current
            val dotIndex = current.indexOf('.')
            if (dotIndex == -1) break
            current = current.substring(dotIndex + 1)
        }
        return null
    }

    /**
     * Streams and indexes a hosts, wildcard, plain-domain, or Adblock domain list.
     * Line-by-line streaming avoids high memory spikes during parsing.
     */
    fun loadFromReader(reader: BufferedReader): Int {
        val localSet = ArrayList<String>(10_000)
        val count = parseFeedInto(reader, localSet)

        val totalRules = synchronized(lock) {
            trackerAndHostDomains.addAll(localSet)
            immutableAdultDomains.size + syncedAdultDomains.size + trackerAndHostDomains.size
        }

        Log.i(TAG, "Loaded $count rules from StevenBlack hosts. Total baseline rules in memory: $totalRules")
        return count
    }

    fun loadFromInputStream(inputStream: InputStream): Int {
        return loadFromReader(BufferedReader(InputStreamReader(inputStream, Charsets.UTF_8)))
    }

    fun addCustomBlockedDomain(domain: String) {
        val clean = domain.lowercase().trimEnd('.')
        if (isValidDomain(clean)) {
            synchronized(lock) {
                allowedDomains.remove(clean)
                customRules.add(clean)
            }
        }
    }

    fun setCustomBlockedDomains(domains: Collection<String>) {
        synchronized(lock) {
            customRules.clear()
            for (d in domains) {
                val clean = d.lowercase().trimEnd('.')
                if (isValidDomain(clean)) {
                    customRules.add(clean)
                }
            }
        }
    }

    fun getCustomBlockedDomains(): Set<String> {
        return synchronized(lock) { customRules.toSet() }
    }

    fun isHardcodedAdultDomain(rawDomain: String): Boolean {
        val domain = rawDomain.lowercase().trimEnd('.')
        return synchronized(lock) { findMatchingRuleInSet(domain, immutableAdultDomains) != null } ||
            findMatchingRuleInSet(domain, syncedAdultDomains) != null
    }

    fun isSyncedAdultDomain(rawDomain: String): Boolean {
        val domain = rawDomain.lowercase().trimEnd('.')
        return findMatchingRuleInSet(domain, syncedAdultDomains) != null
    }

    internal fun isImmutableSeedAdultDomain(rawDomain: String): Boolean {
        val domain = rawDomain.lowercase().trimEnd('.')
        return synchronized(lock) { findMatchingRuleInSet(domain, immutableAdultDomains) != null }
    }

    fun addAllowedDomain(domain: String) {
        val clean = domain.lowercase().trimEnd('.')
        if (isValidDomain(clean) && !isHardcodedAdultDomain(clean)) {
            synchronized(lock) {
                allowedDomains.add(clean)
            }
        }
    }

    fun removeCustomRule(domain: String) {
        val clean = domain.lowercase().trimEnd('.')
        synchronized(lock) {
            customRules.remove(clean)
            allowedDomains.remove(clean)
        }
    }

    fun clearBlocklist() {
        synchronized(lock) {
            trackerAndHostDomains.clear()
        }
    }

    fun getRuleCount(): Int {
        return synchronized(lock) {
            immutableAdultDomains.size + trackerAndHostDomains.size + customRules.size
        } + syncedAdultDomains.size
    }

    /**
     * Seeds essential telemetries, ad-networks, telemetry scrapers, and malware domains
     * to ensure immediate protection upon launch.
     */
    private fun loadDefaultSeedRules() {
        val trackerAndMalwareSeeds = listOf(
            // Telemetry & Spyware Trackers
            "telemetry.sdk.applovin.com",
            "app-measurement.com",
            "firebase-settings.crashlytics.com",
            "telemetry.branch.io",
            "graph.facebook.com",
            "b-graph.facebook.com",
            "pixel.facebook.com",
            "an.facebook.com",
            "events.redditmedia.com",
            "telemetry.sdk.inmobi.com",
            "log.byteoversea.com",
            "mon.musical.ly",

            // Ad Networks & Trackers
            "doubleclick.net",
            "googleads.g.doubleclick.net",
            "pagead2.googlesyndication.com",
            "adservice.google.com",
            "adnxs.com",
            "criteo.com",
            "outbrain.com",
            "taboola.com",
            "popads.net",
            "propellerads.com",
            "adroll.com",
            "scorecardresearch.com",
            "rubiconproject.com",
            "casalemedia.com",
            "moatads.com",
            "chartbeat.net",
            "quantserve.com",
            "adcolony.com",
            "vungle.com",
            "unityads.unity3d.com",
            "chartboost.com",
            "flurry.com",

            // Common Malicious & Phishing Seeds
            "malware-traffic-analysis.net",
            "coinhive.com",
            "coin-hive.com",
            "miner.pr0gramm.com",
            "jsecoin.com",
            "webmine.pro"
        )

        val adultSeeds = listOf(
            // Adult Content Delivery Networks (CDNs) - Blocking these stops streaming video & images
            "phncdn.com",
            "ypncdn.com",
            "xhcdn.com",
            "rncdn3.com",
            "rncdn4.com",
            "rncdn5.com",
            "bcvcdn.com",
            "trafficjunky.com",
            "trafficjunky.net",
            "exosrv.com",
            "ero-advertising.com",
            "juicyads.com",
            "streamtape.com",
            "doodstream.com",
            "voe.sx",

            // Major Global Adult Tube & Streaming Sites
            "pornhub.com",
            "pornhubpremium.com",
            "xvideos.com",
            "xvideos2.com",
            "xvideos3.com",
            "xnxx.com",
            "xnxx2.com",
            "xhamster.com",
            "xhamster.desi",
            "xhamster2.com",
            "xhamster3.com",
            "redtube.com",
            "youporn.com",
            "tube8.com",
            "brazzers.com",
            "spankbang.com",
            "eporner.com",
            "beeg.com",
            "hqporner.com",
            "daftsex.com",
            "porntrex.com",
            "tnaflix.com",
            "txxx.com",
            "heavy-r.com",
            "motherless.com",
            "empflix.com",
            "nuvid.com",
            "youjizz.com",
            "pornone.com",
            "gotporn.com",
            "porn300.com",
            "vporn.com",
            "sunporno.com",
            "anyporn.com",
            "lobstertube.com",
            "pornhat.com",
            "tubepornclassic.com",
            "porngo.com",
            "thumbzilla.com",
            "tubeplus.me",
            "upornia.com",
            "czechav.com",
            "porn555.com",
            "xfreehd.com",
            "pornbox.com",
            "netporn.com",
            "severeporn.com",

            // Webcam, Live Streaming & Escort Networks
            "chaturbate.com",
            "stripchat.com",
            "bongacams.com",
            "livejasmin.com",
            "cam4.com",
            "camsoda.com",
            "myfreecams.com",
            "flirt4free.com",
            "streamate.com",
            "imlive.com",
            "camwhores.tv",
            "camwhorespy.com",
            "faphouse.com",
            "jerkmate.com",
            "naked.com",
            "slutload.com",
            "babestation.tv",
            "jasmin.com",
            "cams.com",
            "webcamromance.com",

            // Subscription, Fan Sites & Leak Aggregators
            "onlyfans.com",
            "fansly.com",
            "coomer.party",
            "coomer.su",
            "kemono.party",
            "kemono.su",
            "thothub.to",
            "thothub.org",
            "erome.com",
            "fapello.com",
            "simpcity.su",
            "bunkr.is",
            "bunkrr.su",
            "cyberdrop.me",
            "leakgirls.com",
            "nude-gals.com",
            "voyeurweb.com",

            // Hentai, Anime & Comic Adult Portals
            "nhentai.net",
            "hanime.tv",
            "hentaihaven.xxx",
            "hentaihaven.red",
            "tsumino.com",
            "hitomi.la",
            "pururin.io",
            "e-hentai.org",
            "exhentai.org",
            "asmhentai.com",
            "simply-hentai.com",
            "multporn.net",
            "hentai2read.com",
            "rule34.xxx",
            "rule34.paheal.net",
            "e621.net",
            "gelbooru.com",
            "danbooru.donmai.us",
            "yande.re",
            "konachan.com",
            "luscious.net",
            "xbooru.com",

            // Adult Dating, Hookup & Classifieds
            "adultfriendfinder.com",
            "fetlife.com",
            "ashleymadison.com",
            "alt.com",
            "casualx.com",
            "fling.com",
            "passion.com",
            "benaughty.com",
            "milffinder.com",
            "snapsext.com",
            "bedegraine.com",
            "hookup.com",
            "pure.app",
            "skipthegames.com",
            "listcrawler.eu",
            "escortalligator.com",
            "bedpage.com"
        )

        synchronized(lock) {
            trackerAndHostDomains.addAll(trackerAndMalwareSeeds)
            immutableAdultDomains.addAll(adultSeeds)
        }
        Log.i(
            TAG,
            "Initialized default seed blocklist with ${adultSeeds.size} immutable adult rules and ${trackerAndMalwareSeeds.size} tracker/malware rules."
        )
    }

    companion object {
        private const val TAG = "DomainBlocklist"
        const val REASON_ADULT_SHIELD = "Adult Shield Blocklist"
        const val REASON_OPEN_SOURCE_ADULT = "Open-Source Adult Filter"

        internal fun parseFeedInto(reader: BufferedReader, target: MutableCollection<String>): Int {
            var count = 0
            reader.use { br ->
                while (true) {
                    val rawLine = br.readLine() ?: break
                    val parsed = parseDomainFromLine(rawLine) ?: continue
                    target.add(parsed)
                    count++
                }
            }
            return count
        }

        /**
         * Zero-regex line parser supporting:
         * - hosts lines (`0.0.0.0 domain`, `127.0.0.1 domain`, with optional `# comment`)
         * - wildcard lines (`*.domain`)
         * - plain domain lines (`domain`)
         * - Adblock domain lines (`||domain^` and `||domain^$modifier`)
         */
        internal fun parseDomainFromLine(rawLine: String): String? {
            val len = rawLine.length
            var start = 0
            while (start < len && rawLine[start].isWhitespace()) start++
            if (start >= len) return null

            val firstChar = rawLine[start]
            if (firstChar == '#' || firstChar == '!' || firstChar == '[') return null
            if (firstChar == '@' && start + 1 < len && rawLine[start + 1] == '@') return null

            var end = start
            while (end < len && rawLine[end] != '#') end++
            while (end > start && rawLine[end - 1].isWhitespace()) end--
            if (end <= start) return null

            val t1Start = start
            var t1End = t1Start
            while (t1End < end && !rawLine[t1End].isWhitespace()) t1End++

            var t2Start = t1End
            while (t2Start < end && rawLine[t2Start].isWhitespace()) t2Start++

            val rawToken: String
            if (t2Start < end) {
                val isHostsPrefix =
                    regionEquals(rawLine, t1Start, t1End, "0.0.0.0") ||
                        regionEquals(rawLine, t1Start, t1End, "127.0.0.1")
                if (!isHostsPrefix) return null

                var t2End = t2Start
                while (t2End < end && !rawLine[t2End].isWhitespace()) t2End++
                rawToken = rawLine.substring(t2Start, t2End)
            } else {
                rawToken = rawLine.substring(t1Start, t1End)
            }

            return normalizeParsedToken(rawToken)
        }

        private fun normalizeParsedToken(token: String): String? {
            if (token.isEmpty()) return null

            var candidate = when {
                token.startsWith("||") -> {
                    var body = token.substring(2)
                    val caretIdx = body.indexOf('^')
                    if (caretIdx >= 0) {
                        body = body.substring(0, caretIdx)
                    } else {
                        val dollarIdx = body.indexOf('$')
                        if (dollarIdx >= 0) {
                            body = body.substring(0, dollarIdx)
                        }
                    }
                    if (body.startsWith("*.")) {
                        body = body.substring(2)
                    }
                    body
                }
                token.startsWith("*.") -> token.substring(2)
                else -> {
                    if (token.indexOf(':') >= 0) return null
                    token
                }
            }

            candidate = candidate.lowercase().trimEnd('.')
            return if (isValidDomain(candidate)) candidate else null
        }

        private fun regionEquals(source: String, start: Int, end: Int, literal: String): Boolean {
            if (end - start != literal.length) return false
            for (i in literal.indices) {
                if (source[start + i] != literal[i]) return false
            }
            return true
        }

        internal fun isValidDomain(domain: String): Boolean {
            val len = domain.length
            if (len < 3 || len > 253) return false
            if (domain == "localhost" ||
                domain == "localhost.localdomain" ||
                domain == "broadcasthost" ||
                domain == "0.0.0.0" ||
                domain == "127.0.0.1" ||
                domain == "255.255.255.255"
            ) {
                return false
            }
            if (domain[0] == '.' || domain[len - 1] == '.' || domain[0] == '-' || domain[len - 1] == '-') {
                return false
            }
            var hasDot = false
            var prevDot = false
            for (i in 0 until len) {
                val c = domain[i]
                if (c == '.') {
                    if (prevDot) return false
                    hasDot = true
                    prevDot = true
                } else {
                    prevDot = false
                    val validChar = (c in 'a'..'z') ||
                        (c in '0'..'9') ||
                        c == '-' ||
                        c == '_' ||
                        (c in 'A'..'Z')
                    if (!validChar) return false
                }
            }
            return hasDot
        }
    }
}

data class BlockResult(
    val isBlocked: Boolean,
    val matchedRule: String?,
    val reason: String
)
