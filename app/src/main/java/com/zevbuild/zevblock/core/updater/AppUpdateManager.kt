package com.zevbuild.zevblock.core.updater

import android.app.ActivityManager
import android.app.DownloadManager
import android.app.PendingIntent
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.IntentSender
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

data class AppReleaseInfo(
    val tagName: String,
    val versionName: String,
    val releaseTitle: String,
    val releaseNotes: String,
    val downloadUrl: String,
    val publishedAt: String = "",
    val assetSize: Long = 0L,
    val expectedSha256: String? = null
)

sealed class UpdateStatus {
    object Idle : UpdateStatus()
    object Checking : UpdateStatus()
    data class UpdateAvailable(val release: AppReleaseInfo) : UpdateStatus()
    object UpToDate : UpdateStatus()
    data class Downloading(val progressPercent: Int) : UpdateStatus()
    data class ReadyToInstall(val apkFile: File, val expectedSha256: String? = null) : UpdateStatus()
    data class Error(val message: String) : UpdateStatus()
}

/**
 * AppUpdateManager:
 * Automatically queries GitHub Releases API for newer ZevBlock versions,
 * manages APK downloads via DownloadManager, and triggers native PackageInstaller
 * with FileProvider URI permissions.
 */
object AppUpdateManager {
    private const val TAG = "AppUpdateManager"
    private const val GITHUB_REPO = "zevbuild/zevblock"
    private const val GITHUB_LATEST_RELEASE_API = "https://api.github.com/repos/$GITHUB_REPO/releases/latest"
    const val UPDATE_CHECK_COOLDOWN_MS = 30L * 60L * 1000L

    private val VERSION_EXTRACT_REGEX = Regex("""\d+(?:\.\d+)*""")
    private val SHA256_BODY_REGEX = Regex("""(?i)SHA-256\s*:\s*([0-9a-f]{64})""")
    private val SHA256_HEX_REGEX = Regex("""\b([0-9a-fA-F]{64})\b""")

    private val _updateStatus = MutableStateFlow<UpdateStatus>(UpdateStatus.Idle)
    val updateStatus: StateFlow<UpdateStatus> = _updateStatus.asStateFlow()

    private val isCheckInProgress = AtomicBoolean(false)
    private val expectedSha256ByTag = ConcurrentHashMap<String, String>()
    private val expectedSha256ByFilePath = ConcurrentHashMap<String, String>()

    @Volatile
    private var activeDownloadId: Long = -1L

    @Volatile
    private var activeReceiver: BroadcastReceiver? = null

    @Volatile
    private var activeInstallReceiver: BroadcastReceiver? = null

    @Volatile
    private var activeCandidateTag: String? = null

    @Volatile
    private var sessionUpdateChecked: Boolean = false

    internal var clockProvider: () -> Long = { System.currentTimeMillis() }
    internal var httpFetchOverride: (suspend () -> Pair<Int, String>)? = null
    internal var packageInstallerSessionCreatorOverride: ((PackageInstaller, PackageInstaller.SessionParams) -> Int)? = null
    internal var packageInstallerCommitOverride: ((PackageInstaller.Session, IntentSender) -> Unit)? = null
    internal var canRequestPackageInstallsOverride: ((Context) -> Boolean)? = null
    internal var apkUriProviderOverride: ((Context, String, File) -> Uri)? = null
    internal var apkSignatureVerifierOverride: ((Context, File) -> Boolean)? = null

    internal fun resetForTest(context: Context? = null) {
        context?.applicationContext?.let { appCtx ->
            unregisterActiveReceiver(appCtx)
            unregisterInstallReceiver(appCtx)
        }
        activeDownloadId = -1L
        activeCandidateTag = null
        sessionUpdateChecked = false
        isCheckInProgress.set(false)
        expectedSha256ByTag.clear()
        expectedSha256ByFilePath.clear()
        clockProvider = { System.currentTimeMillis() }
        httpFetchOverride = null
        packageInstallerSessionCreatorOverride = null
        packageInstallerCommitOverride = null
        canRequestPackageInstallsOverride = null
        apkUriProviderOverride = null
        apkSignatureVerifierOverride = null
        _updateStatus.value = UpdateStatus.Idle
    }

    suspend fun checkForUpdateOncePerSession(context: Context) {
        if (sessionUpdateChecked) return
        sessionUpdateChecked = true
        checkForUpdateIfNeeded(context, force = false)
    }

    /**
     * Checks for updates if no check/download/install is already active and the 30-minute
     * cooldown has elapsed (unless [force] is true).
     */
    suspend fun checkForUpdateIfNeeded(context: Context, force: Boolean = false): UpdateStatus {
        val appContext = context.applicationContext
        val currentStatus = _updateStatus.value
        if (currentStatus is UpdateStatus.Checking ||
            currentStatus is UpdateStatus.Downloading ||
            currentStatus is UpdateStatus.ReadyToInstall
        ) {
            return currentStatus
        }

        if (!force) {
            val now = clockProvider()
            val lastCheckMs = ZevBlockPreferences.getLastUpdateCheckMs(appContext)
            val elapsedMs = now - lastCheckMs
            if (lastCheckMs > 0L && elapsedMs in 0L until UPDATE_CHECK_COOLDOWN_MS) {
                return currentStatus
            }
        }

        return checkForUpdateInternal(appContext, suppressDismissed = !force)
    }

    /**
     * Checks GitHub Releases API for the latest published release.
     */
    suspend fun checkForUpdate(context: Context): UpdateStatus {
        return checkForUpdateInternal(context.applicationContext, suppressDismissed = false)
    }

    private suspend fun checkForUpdateInternal(
        appContext: Context,
        suppressDismissed: Boolean
    ): UpdateStatus = withContext(Dispatchers.IO) {
        if (!isCheckInProgress.compareAndSet(false, true)) {
            return@withContext _updateStatus.value
        }

        AppLogger.init(appContext)
        _updateStatus.value = UpdateStatus.Checking
        AppLogger.i(LogCategory.UPDATER, TAG, "Checking GitHub Releases for updates")

        var connection: HttpURLConnection? = null
        try {
            val (responseCode, responseBody) = httpFetchOverride?.invoke() ?: run {
                val url = URL(GITHUB_LATEST_RELEASE_API)
                val conn = (url.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 10000
                    readTimeout = 10000
                    setRequestProperty("User-Agent", "ZevBlock-Android-App")
                    setRequestProperty("Accept", "application/vnd.github.v3+json")
                }
                connection = conn
                val code = conn.responseCode
                val bodyText = if (code == 200) {
                    conn.inputStream.bufferedReader().use { it.readText() }
                } else {
                    ""
                }
                Pair(code, bodyText)
            }

            ZevBlockPreferences.setLastUpdateCheckMs(appContext, clockProvider())

            if (!isActive) {
                if (_updateStatus.value is UpdateStatus.Checking) {
                    _updateStatus.value = UpdateStatus.Idle
                }
                return@withContext _updateStatus.value
            }

            val existingActiveStatus = _updateStatus.value
            if (existingActiveStatus is UpdateStatus.Downloading ||
                existingActiveStatus is UpdateStatus.ReadyToInstall
            ) {
                return@withContext existingActiveStatus
            }

            if (responseCode != 200) {
                val error = "GitHub API responded with code $responseCode"
                AppLogger.w(LogCategory.UPDATER, TAG, error)
                val status = UpdateStatus.Error(error)
                _updateStatus.value = status
                return@withContext status
            }

            val json = JSONObject(responseBody)

            val tagName = json.optString("tag_name", "")
            val title = json.optString("name", tagName)
            val body = json.optString("body", "Bug fixes and security improvements.")
            val publishedAt = json.optString("published_at", "")

            // Find APK and optional .sha256 checksum asset in assets
            val assets = json.optJSONArray("assets")
            var downloadUrl = ""
            var apkSize = 0L
            var apkAssetName = ""
            var shaAssetUrl = ""

            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.getJSONObject(i)
                    val name = asset.optString("name", "")
                    val url = asset.optString("browser_download_url", "")
                    if (name.endsWith(".apk", ignoreCase = true) && downloadUrl.isBlank()) {
                        downloadUrl = url
                        apkSize = asset.optLong("size", 0L)
                        apkAssetName = name
                    } else if (name.endsWith(".sha256", ignoreCase = true)) {
                        if (shaAssetUrl.isBlank() || (apkAssetName.isNotBlank() && name.equals("$apkAssetName.sha256", ignoreCase = true))) {
                            shaAssetUrl = url
                        }
                    }
                }
            }

            // Fallback to direct releases download URL if assets list is somehow empty
            if (downloadUrl.isBlank() && tagName.isNotBlank()) {
                downloadUrl = "https://github.com/$GITHUB_REPO/releases/download/$tagName/ZevBlock-latest.apk"
            }

            val parsedSha256 = parseExpectedSha256FromBody(body)
                ?: if (shaAssetUrl.isNotBlank() && isValidDownloadUrl(shaAssetUrl)) {
                    fetchSha256FromAsset(shaAssetUrl)
                } else {
                    null
                }

            val currentVersionName = getInstalledVersionName(appContext)
            val hasUpdate = isNewerVersion(currentVersionName, tagName)

            if (!hasUpdate || downloadUrl.isBlank()) {
                ZevBlockPreferences.setDismissedUpdateTag(appContext, null)
                activeCandidateTag = null
                AppLogger.i(LogCategory.UPDATER, TAG, "App is up to date ($currentVersionName)")
                _updateStatus.value = UpdateStatus.UpToDate
                return@withContext UpdateStatus.UpToDate
            }

            val release = AppReleaseInfo(
                tagName = tagName,
                versionName = cleanVersion(tagName),
                releaseTitle = title,
                releaseNotes = body,
                downloadUrl = downloadUrl,
                publishedAt = publishedAt,
                assetSize = apkSize,
                expectedSha256 = parsedSha256
            )
            if (parsedSha256 != null) {
                expectedSha256ByTag[tagName] = parsedSha256
            }
            AppLogger.i(LogCategory.UPDATER, TAG, "Update available: ${release.tagName} (installed=$currentVersionName)")

            var dismissedTag = ZevBlockPreferences.getDismissedUpdateTag(appContext)
            if (dismissedTag != null &&
                release.tagName != dismissedTag &&
                !isNewerVersion(release.tagName, dismissedTag)
            ) {
                ZevBlockPreferences.setDismissedUpdateTag(appContext, null)
                dismissedTag = null
            }

            val isDismissed = release.tagName == dismissedTag
            val autoDownloadEnabled = ZevBlockPreferences.isAutoUpdateDownloadEnabled(appContext)

            if (autoDownloadEnabled && !isDismissed) {
                val existingApk = findReusableApk(appContext, release)
                if (existingApk != null) {
                    activeCandidateTag = release.tagName
                    val ready = UpdateStatus.ReadyToInstall(existingApk, release.expectedSha256)
                    _updateStatus.value = ready
                    AppLogger.i(LogCategory.UPDATER, TAG, "Reusing already downloaded APK for ${release.tagName}")
                    return@withContext ready
                }

                val current = _updateStatus.value
                if (current !is UpdateStatus.Downloading && current !is UpdateStatus.ReadyToInstall) {
                    downloadApk(appContext, release)
                    return@withContext _updateStatus.value
                }
            }

            if (isDismissed && suppressDismissed) {
                activeCandidateTag = null
                _updateStatus.value = UpdateStatus.Idle
                return@withContext UpdateStatus.Idle
            }

            activeCandidateTag = release.tagName
            val available = UpdateStatus.UpdateAvailable(release)
            _updateStatus.value = available
            available
        } catch (e: CancellationException) {
            if (_updateStatus.value is UpdateStatus.Checking) {
                _updateStatus.value = UpdateStatus.Idle
            }
            throw e
        } catch (e: Exception) {
            if (!isActive) {
                if (_updateStatus.value is UpdateStatus.Checking) {
                    _updateStatus.value = UpdateStatus.Idle
                }
                return@withContext _updateStatus.value
            }
            val existingActiveStatus = _updateStatus.value
            if (existingActiveStatus is UpdateStatus.Downloading ||
                existingActiveStatus is UpdateStatus.ReadyToInstall
            ) {
                return@withContext existingActiveStatus
            }
            ZevBlockPreferences.setLastUpdateCheckMs(appContext, clockProvider())
            val error = e.localizedMessage ?: "Network error checking update"
            AppLogger.e(LogCategory.UPDATER, TAG, "Update check failed: $error", e)
            val status = UpdateStatus.Error(error)
            _updateStatus.value = status
            status
        } finally {
            isCheckInProgress.set(false)
            try {
                connection?.disconnect()
            } catch (_: Throwable) {
            }
        }
    }

    /**
     * Determines whether the remote release version is newer than installed version.
     */
    fun isNewerVersion(installed: String, remote: String): Boolean {
        val cleanInstalled = cleanVersion(installed)
        val cleanRemote = cleanVersion(remote)
        if (cleanRemote.isEmpty()) return false

        val installedParts = cleanInstalled.split(".").mapNotNull { it.toIntOrNull() }
        val remoteParts = cleanRemote.split(".").mapNotNull { it.toIntOrNull() }
        if (remoteParts.isEmpty()) return false

        val maxLen = maxOf(installedParts.size, remoteParts.size)
        for (i in 0 until maxLen) {
            val inst = installedParts.getOrElse(i) { 0 }
            val rem = remoteParts.getOrElse(i) { 0 }
            if (rem > inst) return true
            if (rem < inst) return false
        }
        return false
    }

    /**
     * Extracts the numeric dotted version string from tags like:
     * `"v1.2-stable"` -> `"1.2"`, `"release-1.2"` -> `"1.2"`, `"v2026.12.13.2-rc1"` -> `"2026.12.13.2"`.
     */
    fun cleanVersion(raw: String): String {
        return VERSION_EXTRACT_REGEX.find(raw.trim())?.value ?: ""
    }

    fun getInstalledVersionName(context: Context): String {
        return try {
            val pInfo = context.packageManager.getPackageInfo(context.packageName, 0)
            pInfo.versionName ?: "1.0"
        } catch (_: Exception) {
            "1.0"
        }
    }

    /**
     * Validates that download URLs originate exclusively from official GitHub infrastructure over HTTPS.
     */
    fun isValidDownloadUrl(url: String): Boolean {
        return try {
            val parsed = Uri.parse(url)
            val host = parsed.host?.lowercase() ?: return false
            val scheme = parsed.scheme?.lowercase() ?: return false
            scheme == "https" && (
                host == "github.com" ||
                    host == "api.github.com" ||
                    host == "objects.githubusercontent.com" ||
                    host.endsWith(".github.com") ||
                    host.endsWith(".githubusercontent.com")
                )
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Queries DownloadManager for the verified status of [downloadId].
     */
    fun queryDownloadResult(downloadManager: DownloadManager, downloadId: Long): Pair<Int, Int> {
        if (downloadId < 0L) return Pair(-1, -1)
        val query = DownloadManager.Query().setFilterById(downloadId)
        return parseDownloadStatus(downloadManager.query(query))
    }

    /**
     * Parses `(COLUMN_STATUS, COLUMN_REASON)` safely from a DownloadManager cursor.
     */
    fun parseDownloadStatus(cursor: android.database.Cursor?): Pair<Int, Int> {
        cursor?.use {
            if (it.moveToFirst()) {
                val statusIdx = it.getColumnIndex(DownloadManager.COLUMN_STATUS)
                val reasonIdx = it.getColumnIndex(DownloadManager.COLUMN_REASON)
                val status = if (statusIdx >= 0) it.getInt(statusIdx) else -1
                val reason = if (reasonIdx >= 0) it.getInt(reasonIdx) else -1
                return Pair(status, reason)
            }
        }
        return Pair(-1, -1)
    }

    internal fun getActiveDownloadIdForTest(): Long = activeDownloadId

    /**
     * Checks whether this app process is currently in the foreground so Android 10+
     * Background Activity Launch (BAL) restrictions do not silently block installer launch.
     */
    fun isAppInForeground(context: Context): Boolean {
        return try {
            val appProcessInfo = ActivityManager.RunningAppProcessInfo()
            ActivityManager.getMyMemoryState(appProcessInfo)
            appProcessInfo.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND ||
                appProcessInfo.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE
        } catch (_: Throwable) {
            false
        }
    }

    @Synchronized
    private fun unregisterActiveReceiver(appContext: Context) {
        activeReceiver?.let { prev ->
            try {
                appContext.unregisterReceiver(prev)
            } catch (_: IllegalArgumentException) {
            } catch (_: Exception) {
            }
            activeReceiver = null
        }
    }

    @Synchronized
    private fun unregisterInstallReceiver(appContext: Context) {
        activeInstallReceiver?.let { prev ->
            try {
                appContext.unregisterReceiver(prev)
            } catch (_: IllegalArgumentException) {
            } catch (_: Exception) {
            }
            activeInstallReceiver = null
        }
    }

    internal fun getApkDestinationFile(context: Context, tagName: String): File? {
        val downloadsDir = context.applicationContext.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
            ?: return null
        val safeTag = tagName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return File(downloadsDir, "ZevBlock-$safeTag.apk")
    }

    private fun findReusableApk(appContext: Context, release: AppReleaseInfo): File? {
        val destination = getApkDestinationFile(appContext, release.tagName) ?: return null
        if (!destination.exists() || destination.length() <= 0L) return null
        if (release.assetSize > 0L && destination.length() != release.assetSize) return null

        val dlId = activeDownloadId
        if (dlId >= 0L) {
            val dm = appContext.getSystemService(Context.DOWNLOAD_SERVICE) as? DownloadManager
            if (dm != null) {
                val (status, _) = queryDownloadResult(dm, dlId)
                if (status == DownloadManager.STATUS_RUNNING ||
                    status == DownloadManager.STATUS_PENDING ||
                    status == DownloadManager.STATUS_PAUSED
                ) {
                    return null
                }
            }
        }
        return if (verifyDownloadedApk(appContext, destination, release.expectedSha256, updateStatusOnError = false)) {
            destination
        } else {
            null
        }
    }

    internal fun parseExpectedSha256FromBody(body: String?): String? {
        if (body.isNullOrBlank()) return null
        return SHA256_BODY_REGEX.find(body)?.groupValues?.getOrNull(1)?.lowercase()
    }

    private fun fetchSha256FromAsset(assetUrl: String): String? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(assetUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("User-Agent", "ZevBlock-Android-App")
            }
            if (conn.responseCode == 200) {
                val text = conn.inputStream.bufferedReader().use { it.readText() }
                SHA256_HEX_REGEX.find(text)?.groupValues?.getOrNull(1)?.lowercase()
            } else {
                null
            }
        } catch (_: Exception) {
            null
        } finally {
            try {
                conn?.disconnect()
            } catch (_: Throwable) {
            }
        }
    }

    internal fun computeSha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            var bytesRead = input.read(buffer)
            while (bytesRead > 0) {
                digest.update(buffer, 0, bytesRead)
                bytesRead = input.read(buffer)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    internal fun verifyDownloadedApk(
        context: Context,
        apkFile: File,
        expectedSha256: String? = null,
        updateStatusOnError: Boolean = true
    ): Boolean {
        val appContext = context.applicationContext
        if (!apkFile.exists() || apkFile.length() <= 0L) {
            if (updateStatusOnError) {
                _updateStatus.value = UpdateStatus.Error("APK file not found")
            }
            return false
        }

        val targetSha256 = expectedSha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            ?: expectedSha256ByFilePath[apkFile.absolutePath]
            ?: activeCandidateTag?.let { expectedSha256ByTag[it] }

        if (targetSha256 != null) {
            val actualSha256 = try {
                computeSha256(apkFile)
            } catch (e: Exception) {
                AppLogger.e(LogCategory.UPDATER, TAG, "Failed computing APK SHA-256", e)
                apkFile.delete()
                if (updateStatusOnError) {
                    _updateStatus.value = UpdateStatus.Error("Update integrity check failed.")
                }
                return false
            }
            if (actualSha256 != targetSha256) {
                AppLogger.e(LogCategory.UPDATER, TAG, "APK SHA-256 mismatch: expected=$targetSha256 actual=$actualSha256")
                apkFile.delete()
                if (updateStatusOnError) {
                    _updateStatus.value = UpdateStatus.Error("Update integrity check failed (SHA-256 mismatch).")
                }
                return false
            }
        }

        val sigOverride = apkSignatureVerifierOverride
        val signatureOk = if (sigOverride != null) {
            sigOverride(appContext, apkFile)
        } else {
            verifyApkSignatureMatchesInstalled(appContext, apkFile)
        }

        if (!signatureOk) {
            AppLogger.e(LogCategory.UPDATER, TAG, "APK signing certificate mismatch; rejecting update")
            apkFile.delete()
            if (updateStatusOnError) {
                _updateStatus.value = UpdateStatus.Error("Update signing certificate verification failed.")
            }
            return false
        }

        return true
    }

    private fun verifyApkSignatureMatchesInstalled(appContext: Context, apkFile: File): Boolean {
        return try {
            val pm = appContext.packageManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val archiveInfo = pm.getPackageArchiveInfo(
                    apkFile.absolutePath,
                    PackageManager.GET_SIGNING_CERTIFICATES
                )
                val archiveSigners = archiveInfo?.signingInfo?.let { info ->
                    val raw = if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
                    raw?.map { sha256Hex(it.toByteArray()) }?.toSet()
                }.orEmpty()

                if (archiveInfo == null || archiveSigners.isEmpty()) {
                    AppLogger.w(LogCategory.UPDATER, TAG, "Archive signing info unavailable; skipping archive certificate match")
                    return true
                }

                val installedInfo = pm.getPackageInfo(appContext.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                val installedSigners = installedInfo.signingInfo?.let { info ->
                    val raw = if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
                    raw?.map { sha256Hex(it.toByteArray()) }?.toSet()
                }.orEmpty()

                if (installedSigners.isEmpty()) {
                    AppLogger.w(LogCategory.UPDATER, TAG, "Installed signing info unavailable; skipping archive certificate match")
                    return true
                }

                archiveSigners.any { it in installedSigners }
            } else {
                @Suppress("DEPRECATION")
                val archiveInfo = pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                val archiveSigners = archiveInfo?.signatures?.map { sha256Hex(it.toByteArray()) }?.toSet().orEmpty()
                if (archiveInfo == null || archiveSigners.isEmpty()) {
                    AppLogger.w(LogCategory.UPDATER, TAG, "Archive signing info unavailable; skipping archive certificate match")
                    return true
                }

                @Suppress("DEPRECATION")
                val installedInfo = pm.getPackageInfo(appContext.packageName, PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                val installedSigners = installedInfo.signatures?.map { sha256Hex(it.toByteArray()) }?.toSet().orEmpty()
                if (installedSigners.isEmpty()) {
                    AppLogger.w(LogCategory.UPDATER, TAG, "Installed signing info unavailable; skipping archive certificate match")
                    return true
                }

                archiveSigners.any { it in installedSigners }
            }
        } catch (e: Exception) {
            AppLogger.w(LogCategory.UPDATER, TAG, "APK signature check encountered error: ${e.message}")
            true
        }
    }

    private fun sha256Hex(bytes: ByteArray): String {
        return MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }
    }

    /**
     * Downloads the APK file using Android's DownloadManager.
     */
    @Synchronized
    fun downloadApk(context: Context, release: AppReleaseInfo) {
        val appContext = context.applicationContext
        AppLogger.init(appContext)

        if (!isValidDownloadUrl(release.downloadUrl)) {
            AppLogger.w(LogCategory.UPDATER, TAG, "Rejected untrusted update download URL")
            _updateStatus.value = UpdateStatus.Error("Untrusted update download URL rejected for security.")
            return
        }

        val downloadManager = appContext.getSystemService(Context.DOWNLOAD_SERVICE) as? DownloadManager
            ?: run {
                _updateStatus.value = UpdateStatus.Error("DownloadManager unavailable")
                return
            }

        val destination = getApkDestinationFile(appContext, release.tagName) ?: run {
            _updateStatus.value = UpdateStatus.Error("External downloads directory unavailable")
            return
        }

        unregisterActiveReceiver(appContext)

        if (ZevBlockPreferences.getDismissedUpdateTag(appContext) == release.tagName) {
            ZevBlockPreferences.setDismissedUpdateTag(appContext, null)
        }
        activeCandidateTag = release.tagName
        release.expectedSha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }?.let { sha ->
            expectedSha256ByTag[release.tagName] = sha
            expectedSha256ByFilePath[destination.absolutePath] = sha
        }

        if (destination.exists()) {
            destination.delete()
        }

        try {
            val request = DownloadManager.Request(Uri.parse(release.downloadUrl)).apply {
                setTitle("Downloading ZevBlock ${release.tagName}")
                setDescription("Fetching update from GitHub Releases...")
                setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                setDestinationUri(Uri.fromFile(destination))
                setMimeType("application/vnd.android.package-archive")
                setAllowedOverMetered(true)
                setAllowedOverRoaming(true)
            }

            _updateStatus.value = UpdateStatus.Downloading(0)
            val downloadId = downloadManager.enqueue(request)
            activeDownloadId = downloadId
            AppLogger.i(LogCategory.UPDATER, TAG, "Enqueued APK download id=$downloadId for ${release.tagName}")

            val receiver = object : BroadcastReceiver() {
                override fun onReceive(recvContext: Context, intent: Intent) {
                    val id = intent.getLongExtra(DownloadManager.EXTRA_DOWNLOAD_ID, -1L)
                    if (id < 0L || id != activeDownloadId) return

                    try {
                        val (status, reason) = queryDownloadResult(downloadManager, id)
                        if (status == DownloadManager.STATUS_SUCCESSFUL &&
                            destination.exists() &&
                            destination.length() > 0L
                        ) {
                            if (!verifyDownloadedApk(appContext, destination, release.expectedSha256)) {
                                return
                            }
                            AppLogger.i(LogCategory.UPDATER, TAG, "APK download verified (size=${destination.length()}B)")
                            _updateStatus.value = UpdateStatus.ReadyToInstall(destination, release.expectedSha256)
                            if (isAppInForeground(appContext)) {
                                installApk(appContext, destination)
                            } else {
                                AppLogger.i(LogCategory.UPDATER, TAG, "App backgrounded; deferring installer launch to ReadyToInstall UI")
                            }
                        } else {
                            if (destination.exists()) {
                                destination.delete()
                            }
                            AppLogger.e(LogCategory.UPDATER, TAG, "APK download failed (status=$status, reason=$reason)")
                            _updateStatus.value = UpdateStatus.Error("Update download failed (status=$status, reason=$reason)")
                        }
                    } finally {
                        unregisterActiveReceiver(appContext)
                    }
                }
            }

            activeReceiver = receiver
            ContextCompat.registerReceiver(
                appContext,
                receiver,
                IntentFilter(DownloadManager.ACTION_DOWNLOAD_COMPLETE),
                ContextCompat.RECEIVER_EXPORTED
            )
        } catch (e: Exception) {
            unregisterActiveReceiver(appContext)
            AppLogger.e(LogCategory.UPDATER, TAG, "Failed enqueueing APK download", e)
            _updateStatus.value = UpdateStatus.Error("Failed starting download: ${e.message}")
        }
    }

    internal fun isDeviceOwner(context: Context): Boolean {
        return try {
            val appContext = context.applicationContext
            val dpm = appContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            dpm?.isDeviceOwnerApp(appContext.packageName) == true
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Installs the downloaded APK. When running as Device Owner, commits cleanly via
     * [PackageInstaller.Session] so updates succeed even under DISALLOW_INSTALL_UNKNOWN_SOURCES;
     * otherwise (or if session setup fails before commit) falls back to the standard
     * unknown-apps check + FileProvider ACTION_VIEW flow.
     */
    fun installApk(context: Context, apkFile: File) {
        val appContext = context.applicationContext
        AppLogger.init(appContext)
        if (!apkFile.exists() || apkFile.length() <= 0L) {
            _updateStatus.value = UpdateStatus.Error("APK file not found")
            return
        }

        val readySha256 = (_updateStatus.value as? UpdateStatus.ReadyToInstall)
            ?.takeIf { it.apkFile.absolutePath == apkFile.absolutePath }
            ?.expectedSha256
        if (!verifyDownloadedApk(appContext, apkFile, readySha256)) {
            return
        }

        if (isDeviceOwner(appContext)) {
            if (installApkWithPackageInstaller(appContext, apkFile)) {
                return
            }
            AppLogger.w(LogCategory.UPDATER, TAG, "Device Owner PackageInstaller setup failed before commit; falling back to ACTION_VIEW")
        }

        installApkViaActionView(context, apkFile)
    }

    @Synchronized
    private fun installApkWithPackageInstaller(appContext: Context, apkFile: File): Boolean {
        val packageInstaller = try {
            appContext.packageManager.packageInstaller
        } catch (e: Exception) {
            AppLogger.e(LogCategory.UPDATER, TAG, "PackageInstaller unavailable", e)
            return false
        }

        val action = "${appContext.packageName}.INSTALL_COMMIT"
        var session: PackageInstaller.Session? = null
        var sessionId = -1
        var committed = false

        try {
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
                setAppPackageName(appContext.packageName)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
                }
            }

            sessionId = packageInstallerSessionCreatorOverride?.invoke(packageInstaller, params)
                ?: packageInstaller.createSession(params)
            session = packageInstaller.openSession(sessionId)

            session.openWrite("zevblock_update", 0L, apkFile.length()).use { out ->
                apkFile.inputStream().use { input ->
                    input.copyTo(out)
                }
                session.fsync(out)
            }

            unregisterInstallReceiver(appContext)
            val expectedSessionId = sessionId
            val installReceiver = object : BroadcastReceiver() {
                override fun onReceive(recvContext: Context, intent: Intent) {
                    if (intent.hasExtra(PackageInstaller.EXTRA_SESSION_ID)) {
                        val incomingId = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
                        if (incomingId != expectedSessionId) return
                    }

                    val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
                    val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()

                    when (status) {
                        PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                            val confirmIntent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                            } else {
                                @Suppress("DEPRECATION")
                                intent.getParcelableExtra(Intent.EXTRA_INTENT)
                            }
                            if (confirmIntent != null) {
                                confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                try {
                                    appContext.startActivity(confirmIntent)
                                    AppLogger.i(LogCategory.UPDATER, TAG, "Launched PackageInstaller confirmation intent")
                                } catch (e: Exception) {
                                    unregisterInstallReceiver(appContext)
                                    AppLogger.e(LogCategory.UPDATER, TAG, "Failed launching confirmation intent", e)
                                    _updateStatus.value = UpdateStatus.Error("Install confirmation failed: ${e.message}")
                                }
                            } else {
                                unregisterInstallReceiver(appContext)
                                _updateStatus.value = UpdateStatus.Error("Install requires user confirmation, but no intent was provided")
                            }
                        }

                        PackageInstaller.STATUS_SUCCESS -> {
                            unregisterInstallReceiver(appContext)
                            ZevBlockPreferences.setDismissedUpdateTag(appContext, null)
                            activeCandidateTag = null
                            _updateStatus.value = UpdateStatus.Idle
                            AppLogger.i(LogCategory.UPDATER, TAG, "Device Owner PackageInstaller update committed successfully")
                        }

                        else -> {
                            unregisterInstallReceiver(appContext)
                            val detail = message.ifBlank { "status=$status" }
                            AppLogger.e(LogCategory.UPDATER, TAG, "Device Owner PackageInstaller failed: $detail")
                            _updateStatus.value = UpdateStatus.Error("Package installation failed: $detail")
                        }
                    }
                }
            }

            activeInstallReceiver = installReceiver
            ContextCompat.registerReceiver(
                appContext,
                installReceiver,
                IntentFilter(action),
                ContextCompat.RECEIVER_EXPORTED
            )

            val commitIntent = Intent(action).setPackage(appContext.packageName)
            val pendingIntentFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val pendingIntent = PendingIntent.getBroadcast(
                appContext,
                sessionId,
                commitIntent,
                pendingIntentFlags
            )

            packageInstallerCommitOverride?.invoke(session, pendingIntent.intentSender)
                ?: session.commit(pendingIntent.intentSender)
            committed = true
            AppLogger.i(LogCategory.UPDATER, TAG, "Committed Device Owner PackageInstaller session id=$sessionId")
            return true
        } catch (e: Exception) {
            AppLogger.e(LogCategory.UPDATER, TAG, "PackageInstaller session error", e)
            if (!committed) {
                unregisterInstallReceiver(appContext)
                try {
                    session?.abandon()
                } catch (_: Throwable) {
                }
                if (sessionId >= 0) {
                    try {
                        packageInstaller.abandonSession(sessionId)
                    } catch (_: Throwable) {
                    }
                }
            }
            return false
        } finally {
            try {
                session?.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun installApkViaActionView(context: Context, apkFile: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val canInstall = canRequestPackageInstallsOverride?.invoke(context)
                ?: context.packageManager.canRequestPackageInstalls()
            if (!canInstall) {
                val grantIntent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                    data = Uri.parse("package:${context.packageName}")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                try {
                    context.startActivity(grantIntent)
                    AppLogger.i(LogCategory.UPDATER, TAG, "Requested install-unknown-apps permission")
                } catch (e: Exception) {
                    AppLogger.e(LogCategory.UPDATER, TAG, "Failed launching unknown-apps permission settings", e)
                    _updateStatus.value = UpdateStatus.Error("Cannot open install permission settings: ${e.message}")
                }
                return
            }
        }

        try {
            val apkUri = apkUriProviderOverride?.invoke(
                context,
                "${context.packageName}.provider",
                apkFile
            ) ?: FileProvider.getUriForFile(
                context,
                "${context.packageName}.provider",
                apkFile
            )

            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(apkUri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(installIntent)
            AppLogger.i(LogCategory.UPDATER, TAG, "Launched Android package installer")
        } catch (e: Exception) {
            AppLogger.e(LogCategory.UPDATER, TAG, "Failed launching package installer", e)
            _updateStatus.value = UpdateStatus.Error("Failed to launch installer: ${e.message}")
        }
    }

    fun dismissUpdate() {
        activeCandidateTag = null
        _updateStatus.value = UpdateStatus.Idle
    }

    fun dismissUpdate(context: Context) {
        val current = _updateStatus.value
        val tagToDismiss = when (current) {
            is UpdateStatus.UpdateAvailable -> current.release.tagName
            is UpdateStatus.ReadyToInstall, is UpdateStatus.Downloading -> activeCandidateTag
            else -> null
        }
        if (!tagToDismiss.isNullOrBlank()) {
            ZevBlockPreferences.setDismissedUpdateTag(context.applicationContext, tagToDismiss)
        }
        activeCandidateTag = null
        _updateStatus.value = UpdateStatus.Idle
    }
}
