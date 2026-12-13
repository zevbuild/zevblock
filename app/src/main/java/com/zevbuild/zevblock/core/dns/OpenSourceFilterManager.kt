package com.zevbuild.zevblock.core.dns

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.vpn.DnsBlockerVpnService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

internal data class FeedFetchResult(
    val statusCode: Int,
    val body: ByteArray = ByteArray(0),
    val etag: String? = null,
    val lastModified: String? = null
) {
    constructor(
        statusCode: Int,
        bodyText: String,
        etag: String? = null,
        lastModified: String? = null
    ) : this(statusCode, bodyText.toByteArray(Charsets.UTF_8), etag, lastModified)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FeedFetchResult) return false
        return statusCode == other.statusCode &&
            body.contentEquals(other.body) &&
            etag == other.etag &&
            lastModified == other.lastModified
    }

    override fun hashCode(): Int {
        var result = statusCode
        result = 31 * result + body.contentHashCode()
        result = 31 * result + (etag?.hashCode() ?: 0)
        result = 31 * result + (lastModified?.hashCode() ?: 0)
        return result
    }
}

/**
 * Manages curated open-source adult domain blocklists:
 * - Persists user preset selection, auto-sync, Wi-Fi-only, and HTTP cache metadata
 * - Downloads feeds safely from HTTPS pinned hosts with 15 MB cap and ETag/Last-Modified support
 * - Stores cached feeds atomically in `filesDir/filter_feeds/<id>.txt`
 * - Hot-swaps `syncedAdultDomains` in `DomainBlocklistMatcher`
 */
object OpenSourceFilterManager {
    private const val TAG = "OpenSourceFilterManager"
    private const val PREFS_NAME = "zevblock_open_source_filters_prefs"
    private const val FILTER_FEEDS_DIR = "filter_feeds"

    const val MAX_FEED_BYTES = 15L * 1024L * 1024L
    const val SYNC_INTERVAL_MS = 24L * 60L * 60L * 1000L

    private const val CONNECT_TIMEOUT_MS = 15_000
    private const val READ_TIMEOUT_MS = 30_000
    private const val IO_BUFFER_SIZE = 32 * 1024
    private const val MAX_REDIRECTS = 3

    private const val KEY_PRESETS_INITIALIZED = "presets_initialized"
    private const val KEY_ENABLED_PRESETS = "enabled_presets"
    private const val KEY_AUTO_SYNC_ENABLED = "auto_sync_enabled"
    private const val KEY_WIFI_ONLY = "wifi_only"
    private const val KEY_LAST_SYNC_MS = "last_sync_ms"
    private const val KEY_LAST_ERROR = "last_error"
    private const val KEY_ETAG_PREFIX = "etag_"
    private const val KEY_LAST_MODIFIED_PREFIX = "last_modified_"
    private const val KEY_COUNT_PREFIX = "count_"

    private val PINNED_FEED_HOSTS = setOf(
        "raw.githubusercontent.com",
        "cdn.jsdelivr.net",
        "nsfw.oisd.nl"
    )

    private val cacheLoadLock = Any()
    private val isSyncInProgress = AtomicBoolean(false)

    private val _syncState = MutableStateFlow(FilterSyncState())
    val syncState: StateFlow<FilterSyncState> = _syncState.asStateFlow()

    internal var clockProvider: () -> Long = { System.currentTimeMillis() }
    internal var httpFetchOverride: (suspend (url: String, ifNoneMatch: String?, ifModifiedSince: String?) -> FeedFetchResult)? = null
    internal var isMeteredNetworkOverride: ((Context) -> Boolean)? = null

    internal fun resetForTest(context: Context? = null) {
        clockProvider = { System.currentTimeMillis() }
        httpFetchOverride = null
        isMeteredNetworkOverride = null
        isSyncInProgress.set(false)
        context?.applicationContext?.let { appCtx ->
            appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().clear().commit()
            val dir = File(appCtx.filesDir, FILTER_FEEDS_DIR)
            if (dir.exists()) {
                dir.listFiles()?.forEach { it.delete() }
                dir.delete()
            }
        }
        _syncState.value = FilterSyncState()
    }

    fun init(context: Context) {
        val appContext = context.applicationContext
        AppLogger.init(appContext)
        refreshStateFromStorage(
            appContext = appContext,
            totalSyncedDomains = DnsBlockerVpnService.blocklistMatcher.getSyncedAdultRuleCount()
        )
    }

    fun getEnabledPresetIds(context: Context): Set<String> {
        val prefs = prefs(context.applicationContext)
        if (!prefs.getBoolean(KEY_PRESETS_INITIALIZED, false)) {
            return AdultFilterPreset.defaultEnabledIds()
        }
        val stored = prefs.getStringSet(KEY_ENABLED_PRESETS, emptySet()) ?: emptySet()
        return stored.filterTo(HashSet()) { AdultFilterPreset.fromId(it) != null }
    }

    fun setPresetEnabled(context: Context, preset: AdultFilterPreset, enabled: Boolean) {
        val appContext = context.applicationContext
        AppLogger.init(appContext)
        val updated = getEnabledPresetIds(appContext).toMutableSet()
        if (enabled) {
            updated.add(preset.id)
        } else {
            updated.remove(preset.id)
        }
        prefs(appContext).edit()
            .putBoolean(KEY_PRESETS_INITIALIZED, true)
            .putStringSet(KEY_ENABLED_PRESETS, updated)
            .apply()

        AppLogger.i(LogCategory.RULES, TAG, "Preset ${preset.id} toggled: enabled=$enabled")
        loadCachedFeedsIntoMatcher(appContext)
    }

    fun isAutoSyncEnabled(context: Context): Boolean =
        prefs(context.applicationContext).getBoolean(KEY_AUTO_SYNC_ENABLED, true)

    fun setAutoSyncEnabled(context: Context, enabled: Boolean) {
        val appContext = context.applicationContext
        AppLogger.init(appContext)
        prefs(appContext).edit().putBoolean(KEY_AUTO_SYNC_ENABLED, enabled).apply()
        AppLogger.i(LogCategory.DNS, TAG, "Open-source filter auto-sync toggled: enabled=$enabled")
        if (enabled) {
            FilterSyncJobService.schedulePeriodicSync(appContext)
        } else {
            FilterSyncJobService.cancelPeriodicSync(appContext)
        }
        _syncState.value = _syncState.value.copy(autoSyncEnabled = enabled)
    }

    fun isWifiOnly(context: Context): Boolean =
        prefs(context.applicationContext).getBoolean(KEY_WIFI_ONLY, true)

    fun setWifiOnly(context: Context, wifiOnly: Boolean) {
        val appContext = context.applicationContext
        AppLogger.init(appContext)
        prefs(appContext).edit().putBoolean(KEY_WIFI_ONLY, wifiOnly).apply()
        AppLogger.i(LogCategory.DNS, TAG, "Open-source filter Wi-Fi-only toggled: wifiOnly=$wifiOnly")
        if (isAutoSyncEnabled(appContext)) {
            FilterSyncJobService.schedulePeriodicSync(appContext)
        }
        _syncState.value = _syncState.value.copy(wifiOnly = wifiOnly)
    }

    fun loadCachedFeedsIntoMatcher(
        context: Context,
        matcher: DomainBlocklistMatcher = DnsBlockerVpnService.blocklistMatcher
    ): Int {
        val appContext = context.applicationContext
        AppLogger.init(appContext)

        synchronized(cacheLoadLock) {
            val prefs = prefs(appContext)
            val enabledIds = getEnabledPresetIds(appContext)
            val combined = HashSet<String>(16_384)
            val perPresetCounts = LinkedHashMap<String, Int>(AdultFilterPreset.entries.size)
            val prefsEditor = prefs.edit()

            for (preset in AdultFilterPreset.entries) {
                if (preset.id in enabledIds) {
                    val file = feedFile(appContext, preset)
                    val parsedCount = if (file.isFile && file.length() in 1L..MAX_FEED_BYTES) {
                        try {
                            BufferedReader(
                                InputStreamReader(FileInputStream(file), Charsets.UTF_8),
                                65_536
                            ).use { reader ->
                                DomainBlocklistMatcher.parseFeedInto(reader, combined)
                            }
                        } catch (e: Exception) {
                            AppLogger.w(LogCategory.DNS, TAG, "Failed reading cached feed ${preset.id}: ${e.message}")
                            0
                        }
                    } else {
                        0
                    }
                    perPresetCounts[preset.id] = parsedCount
                    prefsEditor.putInt("$KEY_COUNT_PREFIX${preset.id}", parsedCount)
                } else {
                    perPresetCounts[preset.id] = 0
                    prefsEditor.putInt("$KEY_COUNT_PREFIX${preset.id}", 0)
                }
            }
            prefsEditor.apply()

            matcher.replaceSyncedAdultDomains(combined)
            val totalSynced = matcher.getSyncedAdultRuleCount()
            refreshStateFromStorage(
                appContext = appContext,
                totalSyncedDomains = totalSynced,
                perPresetCountsOverride = perPresetCounts
            )
            AppLogger.i(
                LogCategory.DNS,
                TAG,
                "Loaded $totalSynced cached adult filter domains across ${enabledIds.size} enabled presets"
            )
            return totalSynced
        }
    }

    suspend fun syncNow(
        context: Context,
        bypassWifiCheck: Boolean = true,
        matcher: DomainBlocklistMatcher = DnsBlockerVpnService.blocklistMatcher
    ): Boolean = withContext(Dispatchers.IO) {
        val appContext = context.applicationContext
        AppLogger.init(appContext)

        if (!bypassWifiCheck && isWifiOnly(appContext) && isNetworkMetered(appContext)) {
            AppLogger.i(LogCategory.DNS, TAG, "Skipped filter sync: metered network while Wi-Fi-only is enabled")
            return@withContext false
        }

        if (!isSyncInProgress.compareAndSet(false, true)) {
            return@withContext false
        }

        refreshStateFromStorage(
            appContext = appContext,
            totalSyncedDomains = matcher.getSyncedAdultRuleCount(),
            isSyncing = true,
            clearError = true
        )

        val prefs = prefs(appContext)
        val enabledIds = getEnabledPresetIds(appContext)
        var allSucceeded = true
        var anySucceeded = false
        var lastFailureMessage: String? = null

        try {
            if (enabledIds.isEmpty()) {
                val now = clockProvider()
                prefs.edit()
                    .putLong(KEY_LAST_SYNC_MS, now)
                    .remove(KEY_LAST_ERROR)
                    .apply()
                loadCachedFeedsIntoMatcher(appContext, matcher)
                AppLogger.i(LogCategory.DNS, TAG, "Filter sync skipped: no presets enabled")
                return@withContext true
            }

            for (preset in AdultFilterPreset.entries) {
                if (preset.id !in enabledIds) continue

                val cachedFile = feedFile(appContext, preset)
                val hasValidCache = cachedFile.isFile && cachedFile.length() in 1L..MAX_FEED_BYTES
                val cachedEtag = if (hasValidCache) prefs.getString("$KEY_ETAG_PREFIX${preset.id}", null) else null
                val cachedLastMod = if (hasValidCache) prefs.getString("$KEY_LAST_MODIFIED_PREFIX${preset.id}", null) else null

                val candidateUrls = listOfNotNull(preset.primaryUrl, preset.mirrorUrl)
                var presetSucceeded = false
                var presetError: String? = null

                for (candidateUrl in candidateUrls) {
                    if (!isValidFeedUrl(candidateUrl)) {
                        presetError = "${preset.displayName} rejected invalid feed source"
                        continue
                    }

                    try {
                        val response = httpFetchOverride?.invoke(candidateUrl, cachedEtag, cachedLastMod)
                            ?: fetchFeedOverHttps(candidateUrl, cachedEtag, cachedLastMod)

                        when (response.statusCode) {
                            HttpURLConnection.HTTP_NOT_MODIFIED -> {
                                if (!hasValidCache) {
                                    presetError = "${preset.displayName} returned 304 without local cache"
                                    continue
                                }
                                prefs.edit().apply {
                                    response.etag?.takeIf { it.isNotBlank() }?.let {
                                        putString("$KEY_ETAG_PREFIX${preset.id}", it)
                                    }
                                    response.lastModified?.takeIf { it.isNotBlank() }?.let {
                                        putString("$KEY_LAST_MODIFIED_PREFIX${preset.id}", it)
                                    }
                                }.apply()
                                presetSucceeded = true
                                AppLogger.d(LogCategory.DNS, TAG, "Preset ${preset.id} unchanged (304 Not Modified)")
                                break
                            }
                            HttpURLConnection.HTTP_OK -> {
                                val bytes = response.body
                                if (bytes.isEmpty()) {
                                    presetError = "${preset.displayName} returned empty feed"
                                    continue
                                }
                                if (bytes.size.toLong() > MAX_FEED_BYTES) {
                                    presetError = "${preset.displayName} exceeded 15 MB limit"
                                    continue
                                }

                                writeFeedAtomically(appContext, preset, bytes)
                                prefs.edit().apply {
                                    val etag = response.etag?.takeIf { it.isNotBlank() }
                                    if (etag != null) {
                                        putString("$KEY_ETAG_PREFIX${preset.id}", etag)
                                    } else {
                                        remove("$KEY_ETAG_PREFIX${preset.id}")
                                    }
                                    val lastMod = response.lastModified?.takeIf { it.isNotBlank() }
                                    if (lastMod != null) {
                                        putString("$KEY_LAST_MODIFIED_PREFIX${preset.id}", lastMod)
                                    } else {
                                        remove("$KEY_LAST_MODIFIED_PREFIX${preset.id}")
                                    }
                                }.apply()
                                presetSucceeded = true
                                AppLogger.i(
                                    LogCategory.DNS,
                                    TAG,
                                    "Updated preset ${preset.id} cache (${bytes.size / 1024} KB)"
                                )
                                break
                            }
                            else -> {
                                presetError = "${preset.displayName} failed (HTTP ${response.statusCode})"
                            }
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        presetError = "${preset.displayName} sync error"
                        AppLogger.w(LogCategory.DNS, TAG, "Preset ${preset.id} fetch failed: ${e.javaClass.simpleName}")
                    }
                }

                if (presetSucceeded) {
                    anySucceeded = true
                } else {
                    allSucceeded = false
                    lastFailureMessage = presetError ?: "${preset.displayName} sync failed"
                }
            }

            if (anySucceeded) {
                prefs.edit().putLong(KEY_LAST_SYNC_MS, clockProvider()).apply()
            }

            if (allSucceeded) {
                prefs.edit().remove(KEY_LAST_ERROR).apply()
            } else {
                prefs.edit().putString(KEY_LAST_ERROR, lastFailureMessage ?: "Filter sync failed").apply()
            }

            val totalLoaded = loadCachedFeedsIntoMatcher(appContext, matcher)
            if (allSucceeded) {
                AppLogger.i(
                    LogCategory.DNS,
                    TAG,
                    "Filter sync completed: $totalLoaded domains active across ${enabledIds.size} presets"
                )
            } else {
                AppLogger.w(
                    LogCategory.DNS,
                    TAG,
                    "Filter sync completed with errors ($totalLoaded active domains): $lastFailureMessage"
                )
            }
            allSucceeded
        } finally {
            isSyncInProgress.set(false)
            refreshStateFromStorage(
                appContext = appContext,
                totalSyncedDomains = matcher.getSyncedAdultRuleCount(),
                isSyncing = false
            )
        }
    }

    suspend fun syncIfDue(
        context: Context,
        matcher: DomainBlocklistMatcher = DnsBlockerVpnService.blocklistMatcher
    ): Boolean {
        val appContext = context.applicationContext
        if (!isAutoSyncEnabled(appContext)) return false

        val now = clockProvider()
        val lastSyncMs = prefs(appContext).getLong(KEY_LAST_SYNC_MS, 0L)
        if (lastSyncMs > 0L && (now - lastSyncMs) in 0L until SYNC_INTERVAL_MS) {
            return false
        }
        return syncNow(
            context = appContext,
            bypassWifiCheck = false,
            matcher = matcher
        )
    }

    fun isValidFeedUrl(url: String): Boolean {
        if (url.isBlank()) return false
        return try {
            val uri = Uri.parse(url.trim())
            val scheme = uri.scheme?.lowercase() ?: return false
            val host = uri.host?.lowercase() ?: return false
            val userInfoEmpty = uri.userInfo.isNullOrEmpty()
            val portValid = uri.port == -1 || uri.port == 443
            scheme == "https" && userInfoEmpty && portValid && host in PINNED_FEED_HOSTS
        } catch (_: Exception) {
            false
        }
    }

    private fun isNetworkMetered(context: Context): Boolean {
        isMeteredNetworkOverride?.let { return it.invoke(context) }
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return false
            val activeNetwork = cm.activeNetwork
            if (activeNetwork != null) {
                val caps = cm.getNetworkCapabilities(activeNetwork)
                if (caps != null) {
                    return !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                }
            }
            cm.isActiveNetworkMetered
        } catch (_: Throwable) {
            false
        }
    }

    private fun fetchFeedOverHttps(
        initialUrl: String,
        ifNoneMatch: String?,
        ifModifiedSince: String?
    ): FeedFetchResult {
        var currentUrl = initialUrl
        for (hop in 0..MAX_REDIRECTS) {
            if (!isValidFeedUrl(currentUrl)) {
                throw SecurityException("Rejected non-pinned feed URL")
            }
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    connectTimeout = CONNECT_TIMEOUT_MS
                    readTimeout = READ_TIMEOUT_MS
                    setRequestProperty("User-Agent", "ZevBlock-Android-FilterSync")
                    if (!ifNoneMatch.isNullOrBlank()) {
                        setRequestProperty("If-None-Match", ifNoneMatch)
                    }
                    if (!ifModifiedSince.isNullOrBlank()) {
                        setRequestProperty("If-Modified-Since", ifModifiedSince)
                    }
                }
                val code = conn.responseCode
                if (code == HttpURLConnection.HTTP_MOVED_PERM ||
                    code == HttpURLConnection.HTTP_MOVED_TEMP ||
                    code == 307 ||
                    code == 308
                ) {
                    val location = conn.getHeaderField("Location")
                        ?: throw IOException("Redirect without Location")
                    val resolved = URL(URL(currentUrl), location).toString()
                    if (!isValidFeedUrl(resolved)) {
                        throw SecurityException("Redirected to non-pinned host")
                    }
                    currentUrl = resolved
                    continue
                }

                val etag = conn.getHeaderField("ETag")
                val lastMod = conn.getHeaderField("Last-Modified")
                if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                    return FeedFetchResult(code, ByteArray(0), etag, lastMod)
                }
                if (code != HttpURLConnection.HTTP_OK) {
                    return FeedFetchResult(code, ByteArray(0), etag, lastMod)
                }

                val contentLength = conn.contentLengthLong
                if (contentLength > MAX_FEED_BYTES) {
                    throw IOException("Feed Content-Length exceeds 15 MB limit")
                }

                val initialCapacity = if (contentLength > 0L) contentLength.toInt() else 64 * 1024
                val out = ByteArrayOutputStream(initialCapacity)
                val buffer = ByteArray(IO_BUFFER_SIZE)
                var totalRead = 0L
                conn.inputStream.use { input ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        totalRead += read
                        if (totalRead > MAX_FEED_BYTES) {
                            throw IOException("Feed body exceeded 15 MB limit")
                        }
                        out.write(buffer, 0, read)
                    }
                }
                return FeedFetchResult(code, out.toByteArray(), etag, lastMod)
            } finally {
                try {
                    conn?.disconnect()
                } catch (_: Throwable) {
                }
            }
        }
        throw IOException("Too many redirects fetching feed")
    }

    private fun writeFeedAtomically(context: Context, preset: AdultFilterPreset, bytes: ByteArray) {
        val dir = File(context.filesDir, FILTER_FEEDS_DIR)
        if (!dir.exists()) {
            dir.mkdirs()
        }
        val target = File(dir, "${preset.id}.txt")
        val tmp = File(dir, "${preset.id}.txt.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(bytes)
                fos.flush()
                try {
                    fos.fd.sync()
                } catch (_: Exception) {
                }
            }
            if (!tmp.renameTo(target)) {
                if (target.exists() && !target.delete()) {
                    throw IOException("Could not replace cached feed ${preset.id}")
                }
                if (!tmp.renameTo(target)) {
                    throw IOException("Could not finalize cached feed ${preset.id}")
                }
            }
        } catch (e: Exception) {
            try {
                if (tmp.exists()) tmp.delete()
            } catch (_: Exception) {
            }
            throw e
        }
    }

    private fun refreshStateFromStorage(
        appContext: Context,
        totalSyncedDomains: Int,
        isSyncing: Boolean = isSyncInProgress.get(),
        clearError: Boolean = false,
        perPresetCountsOverride: Map<String, Int>? = null
    ) {
        val prefs = prefs(appContext)
        val enabledIds = getEnabledPresetIds(appContext)
        val counts = perPresetCountsOverride ?: AdultFilterPreset.entries.associate { preset ->
            val count = if (preset.id in enabledIds) {
                prefs.getInt("$KEY_COUNT_PREFIX${preset.id}", 0)
            } else {
                0
            }
            preset.id to count
        }
        val lastError = if (clearError) null else prefs.getString(KEY_LAST_ERROR, null)
        _syncState.value = FilterSyncState(
            isSyncing = isSyncing,
            lastSyncMs = prefs.getLong(KEY_LAST_SYNC_MS, 0L),
            enabledPresetIds = enabledIds,
            perPresetCounts = counts,
            totalSyncedDomains = totalSyncedDomains,
            autoSyncEnabled = prefs.getBoolean(KEY_AUTO_SYNC_ENABLED, true),
            wifiOnly = prefs.getBoolean(KEY_WIFI_ONLY, true),
            lastError = lastError
        )
    }

    private fun feedFile(context: Context, preset: AdultFilterPreset): File =
        File(File(context.filesDir, FILTER_FEEDS_DIR), "${preset.id}.txt")

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
