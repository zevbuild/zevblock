package com.zevbuild.zevblock.receiver

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import android.widget.Toast
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory

/**
 * ShieldDeviceAdminReceiver handles Device Administrator and Device Owner lifecycle events.
 * It enforces anti-uninstall blocks, safe mode restrictions, and always-on VPN lockdown.
 */
class ShieldDeviceAdminReceiver : DeviceAdminReceiver() {

    override fun onEnabled(context: Context, intent: Intent) {
        super.onEnabled(context, intent)
        AppLogger.init(context)
        Log.i(TAG, "ZevBlock Device Administrator successfully enabled.")
        AppLogger.i(LogCategory.SECURITY, TAG, "Device Administrator enabled")
        Toast.makeText(context, "ZevBlock Device Admin Enabled", Toast.LENGTH_SHORT).show()
    }

    override fun onDisableRequested(context: Context, intent: Intent): CharSequence {
        AppLogger.init(context)
        Log.w(TAG, "ZevBlock Device Administrator disable requested by user.")
        AppLogger.w(LogCategory.SECURITY, TAG, "Device Administrator disable requested")
        return "Warning: Disabling ZevBlock Device Admin will remove system-level anti-bypass restrictions."
    }

    override fun onDisabled(context: Context, intent: Intent) {
        super.onDisabled(context, intent)
        AppLogger.init(context)
        Log.w(TAG, "ZevBlock Device Administrator disabled.")
        AppLogger.w(LogCategory.SECURITY, TAG, "Device Administrator disabled")
        Toast.makeText(context, "ZevBlock Device Admin Disabled", Toast.LENGTH_SHORT).show()
    }

    override fun onLockTaskModeEntering(context: Context, intent: Intent, pkg: String) {
        super.onLockTaskModeEntering(context, intent, pkg)
        AppLogger.init(context)
        Log.i(TAG, "Entered Lock Task mode with package: $pkg")
        AppLogger.i(LogCategory.SECURITY, TAG, "Lock Task mode entered ($pkg)")
    }

    override fun onLockTaskModeExiting(context: Context, intent: Intent) {
        super.onLockTaskModeExiting(context, intent)
        AppLogger.init(context)
        Log.i(TAG, "Exited Lock Task mode")
        AppLogger.i(LogCategory.SECURITY, TAG, "Lock Task mode exited")
    }

    companion object {
        private const val TAG = "ShieldDeviceAdmin"
    }
}
