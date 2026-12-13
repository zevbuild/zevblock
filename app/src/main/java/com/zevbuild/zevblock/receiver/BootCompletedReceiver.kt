package com.zevbuild.zevblock.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.UserManager
import android.util.Log
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.CrashGuardManager
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.core.dns.FilterSyncJobService
import com.zevbuild.zevblock.core.dns.OpenSourceFilterManager
import com.zevbuild.zevblock.core.prefs.ZevBlockPreferences
import com.zevbuild.zevblock.vpn.DnsBlockerVpnService

/**
 * BootCompletedReceiver listens for system boot and package upgrade broadcasts
 * to re-verify device restrictions and resume protection when VPN was expected active
 * and VPN consent is already granted.
 */
class BootCompletedReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        Log.i(TAG, "ZevBlock BootCompletedReceiver received action: $action")

        when (action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                try {
                    val userManager = context.getSystemService(Context.USER_SERVICE) as? UserManager
                    if (userManager != null && !userManager.isUserUnlocked) {
                        Log.i(TAG, "Skipping $action auto-start: user credential storage not unlocked yet.")
                        return
                    }

                    CrashGuardManager.initContext(context)
                    ZevBlockPreferences.applyFromStorage(context)
                    OpenSourceFilterManager.init(context)
                    FilterSyncJobService.schedulePeriodicSync(context)

                    val vpnExpected = ZevBlockPreferences.isVpnExpectedActive(context)
                    if (!vpnExpected) {
                        Log.i(TAG, "Skipping auto-start on $action: VPN was intentionally paused/inactive.")
                        AppLogger.i(LogCategory.SYSTEM, TAG, "Skipping VPN auto-start on $action: vpnExpectedActive=false")
                        return
                    }

                    // Only auto-start VPN service if the user has already granted VPN consent.
                    // Starting a VpnService when VpnService.prepare() != null causes establish() to return null
                    // and triggers ForegroundServiceStartNotAllowedException / crash loops on Android 12-15.
                    val prepareIntent = VpnService.prepare(context)
                    if (prepareIntent == null) {
                        Log.i(TAG, "VPN permission & expected-active verified post-boot/update. Launching DNS Sinkhole...")
                        AppLogger.i(LogCategory.VPN, TAG, "Auto-starting DNS sinkhole VPN after $action")
                        DnsBlockerVpnService.start(context)
                    } else {
                        Log.i(TAG, "Skipping auto-start on $action: VPN consent not yet granted by user.")
                        AppLogger.w(LogCategory.VPN, TAG, "Skipping VPN auto-start on $action: VPN consent not granted")
                    }
                } catch (t: Throwable) {
                    Log.e(TAG, "Failed to auto-start DnsBlockerVpnService on $action", t)
                    AppLogger.e(LogCategory.SYSTEM, TAG, "Failed to auto-start VPN on $action", t)
                    CrashGuardManager.recordHandledException("BootCompletedReceiver", t, autoRecovered = true)
                }
            }
        }
    }

    companion object {
        private const val TAG = "BootCompletedReceiver"
    }
}
