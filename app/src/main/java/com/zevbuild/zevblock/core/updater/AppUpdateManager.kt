package com.zevbuild.zevblock.core.updater

import android.app.ActivityManager
import android.app.DownloadManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

data class AppReleaseInfo(
    val tagName: String,
    val versionName: String,
    val releaseTitle: String,
    val releaseNotes: String,
    val downloadUrl: String,
    val publishedAt: String = "",
    val assetSize: Long = 0L
)

sealed class UpdateStatus {
    object Idle : UpdateStatus()
    object Checking : UpdateStatus()
    data class UpdateAvailable(val release: AppReleaseInfo) : UpdateStatus()
    object UpToDate : UpdateStatus()
    data class Downloading(val progressPercent: Int) : UpdateStatus()
    data class ReadyToInstall(val apkFile: File) : UpdateStatus()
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

    private val VERSION_EXTRACT_REGEX = Regex("""\d+(?:\.\d+)*""")

    private val _updateStatus = MutableStateFlow<UpdateStatus>(UpdateStatus.Idle)
    val updateStatus: StateFlow<UpdateStatus> = _updateStatus.asStateFlow()

    @Volatile
    private var activeDownloadId: Long = -1L

    @Volatile
    private var activeReceiver: BroadcastReceiver? = null

    @Volatile
    private var sessionUpdateChecked: Boolean = false

    suspend fun checkForUpdateOncePerSession(context: Context) {
        if (sessionUpdateChecked) return
        sessionUpdateChecked = true
        checkForUpdate(context)
    }

    /**
     * Checks GitHub Releases API for the latest published release.
     */
    suspend fun checkForUpdate(context: Context): UpdateStatus = withContext(Dispatchers.IO) {
        val appContext = context.applicationContext
        AppLogger.init(appContext)
        _updateStatus.value = UpdateStatus.Checking
        AppLogger.i(LogCategory.UPDATER, TAG, "Checking GitHub Releases for updates")

        var connection: HttpURLConnection? = null
        try {
            val url = URL(GITHUB_LATEST_RELEASE_API)
            connection = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 10000
                readTimeout = 10000
                setRequestProperty("User-Agent", "ZevBlock-Android-App")
                setRequestProperty("Accept", "application/vnd.github.v3+json")
            }

            val responseCode = connection.responseCode
            if (responseCode != 200) {
                val error = "GitHub API responded with code $responseCode"
                AppLogger.w(LogCategory.UPDATER, TAG, error)
                val status = UpdateStatus.Error(error)
                _updateStatus.value = status
                return@withContext status
            }

            val responseBody = connection.inputStream.bufferedReader().use { it.readText() }
            val json = JSONObject(responseBody)

            val tagName = json.optString("tag_name", "")
            val title = json.optString("name", tagName)
            val body = json.optString("body", "Bug fixes and security improvements.")
            val publishedAt = json.optString("published_at", "")

            // Find APK in assets
            val assets = json.optJSONArray("assets")
            var downloadUrl = ""
            var apkSize = 0L

            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.getJSONObject(i)
                    val name = asset.optString("name", "")
                    if (name.endsWith(".apk", ignoreCase = true)) {
                        downloadUrl = asset.optString("browser_download_url", "")
                        apkSize = asset.optLong("size", 0L)
                        break
                    }
                }
            }

            // Fallback to direct releases download URL if assets list is somehow empty
            if (downloadUrl.isBlank() && tagName.isNotBlank()) {
                downloadUrl = "https://github.com/$GITHUB_REPO/releases/download/$tagName/ZevBlock-latest.apk"
            }

            val currentVersionName = getInstalledVersionName(appContext)
            val hasUpdate = isNewerVersion(currentVersionName, tagName)

            val status = if (hasUpdate && downloadUrl.isNotBlank()) {
                val release = AppReleaseInfo(
                    tagName = tagName,
                    versionName = cleanVersion(tagName),
                    releaseTitle = title,
                    releaseNotes = body,
                    downloadUrl = downloadUrl,
                    publishedAt = publishedAt,
                    assetSize = apkSize
                )
                AppLogger.i(LogCategory.UPDATER, TAG, "Update available: ${release.tagName} (installed=$currentVersionName)")
                UpdateStatus.UpdateAvailable(release)
            } else {
                AppLogger.i(LogCategory.UPDATER, TAG, "App is up to date ($currentVersionName)")
                UpdateStatus.UpToDate
            }

            _updateStatus.value = status
            status
        } catch (e: Exception) {
            val error = e.localizedMessage ?: "Network error checking update"
            AppLogger.e(LogCategory.UPDATER, TAG, "Update check failed: $error", e)
            val status = UpdateStatus.Error(error)
            _updateStatus.value = status
            status
        } finally {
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
        if (downloadId <= 0L) return Pair(-1, -1)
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

        unregisterActiveReceiver(appContext)

        val safeTag = release.tagName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val fileName = "ZevBlock-$safeTag.apk"
        val destination = File(appContext.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), fileName)
        if (destination.exists()) {
            destination.delete()
        }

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
                if (id <= 0L || id != activeDownloadId) return

                try {
                    val (status, reason) = queryDownloadResult(downloadManager, id)
                    if (status == DownloadManager.STATUS_SUCCESSFUL &&
                        destination.exists() &&
                        destination.length() > 0L
                    ) {
                        AppLogger.i(LogCategory.UPDATER, TAG, "APK download verified (size=${destination.length()}B)")
                        _updateStatus.value = UpdateStatus.ReadyToInstall(destination)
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
    }

    /**
     * Prompts the Android Package Installer to install the downloaded APK.
     */
    fun installApk(context: Context, apkFile: File) {
        val appContext = context.applicationContext
        AppLogger.init(appContext)
        if (!apkFile.exists() || apkFile.length() <= 0L) {
            _updateStatus.value = UpdateStatus.Error("APK file not found")
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            if (!context.packageManager.canRequestPackageInstalls()) {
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
            val apkUri = FileProvider.getUriForFile(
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
        _updateStatus.value = UpdateStatus.Idle
    }
}
