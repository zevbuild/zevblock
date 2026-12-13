package com.zevbuild.zevblock.core.admin

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.UserManager
import android.util.Log
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import com.zevbuild.zevblock.receiver.ShieldDeviceAdminReceiver

/**
 * DeviceAdminManager interacts with Android's DevicePolicyManager to enforce
 * system-level anti-bypass restrictions when running as Device Owner or Device Administrator.
 */
class DeviceAdminManager(private val context: Context) {

    private val appContext = context.applicationContext
    private val dpm: DevicePolicyManager =
        appContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
    private val userManager: UserManager =
        appContext.getSystemService(Context.USER_SERVICE) as UserManager

    val adminComponent: ComponentName =
        ComponentName(appContext, ShieldDeviceAdminReceiver::class.java)

    init {
        AppLogger.init(appContext)
    }

    /**
     * Checks if this application is provisioned as the Android Device Owner.
     * Full anti-bypass controls (such as blocking uninstall and safe boot) require Device Owner.
     */
    fun isDeviceOwner(): Boolean {
        return try {
            dpm.isDeviceOwnerApp(appContext.packageName)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to check Device Owner status", e)
            false
        }
    }

    /**
     * Checks if this application is provisioned as a Profile Owner (e.g. Work Profile).
     */
    fun isProfileOwner(): Boolean {
        return try {
            dpm.isProfileOwnerApp(appContext.packageName)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to check Profile Owner status", e)
            false
        }
    }

    /**
     * Checks if standard Device Administrator privilege is active.
     */
    fun isAdminActive(): Boolean {
        return try {
            dpm.isAdminActive(adminComponent)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to check Admin Active status", e)
            false
        }
    }

    /**
     * Prevents the user or malicious actors from uninstalling ZevBlock.
     * Requires Device Owner or Profile Owner.
     */
    fun setUninstallBlocked(blocked: Boolean): Boolean {
        if (!isDeviceOwner() && !isProfileOwner()) {
            Log.w(TAG, "Cannot setUninstallBlocked: App is not Device Owner or Profile Owner.")
            return false
        }
        return try {
            dpm.setUninstallBlocked(adminComponent, appContext.packageName, blocked)
            Log.i(TAG, "Uninstall blocked state updated to: $blocked")
            AppLogger.i(LogCategory.SECURITY, TAG, "Uninstall blocked=$blocked")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Error while setting uninstall blocked", e)
            AppLogger.e(LogCategory.SECURITY, TAG, "Failed setting uninstall blocked=$blocked", e)
            false
        }
    }

    /**
     * Checks if uninstallation is currently blocked for this application.
     */
    fun isUninstallBlocked(): Boolean {
        return try {
            if (isDeviceOwner() || isProfileOwner()) {
                dpm.isUninstallBlocked(adminComponent, appContext.packageName)
            } else {
                false
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to query uninstall blocked state", e)
            false
        }
    }

    /**
     * Enforces Always-On VPN with lockdown mode. When lockdown is enabled,
     * network traffic is strictly blocked if the VPN is not connected.
     * Requires Device Owner or Profile Owner.
     */
    fun setAlwaysOnVpnPackage(vpnPackage: String? = appContext.packageName, lockdown: Boolean = true): Boolean {
        if (!isDeviceOwner() && !isProfileOwner()) {
            Log.w(TAG, "Cannot setAlwaysOnVpnPackage: Not Device Owner or Profile Owner.")
            return false
        }
        return try {
            dpm.setAlwaysOnVpnPackage(adminComponent, vpnPackage, lockdown)
            Log.i(TAG, "Always-on VPN configured for $vpnPackage with lockdown=$lockdown")
            AppLogger.i(LogCategory.SECURITY, TAG, "Always-on VPN set (lockdown=$lockdown)")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to set Always-On VPN package", e)
            AppLogger.e(LogCategory.SECURITY, TAG, "Failed setting Always-On VPN", e)
            false
        }
    }

    /**
     * Clears Always-On VPN requirement.
     */
    fun clearAlwaysOnVpnPackage(): Boolean {
        if (!isDeviceOwner() && !isProfileOwner()) return false
        return try {
            dpm.setAlwaysOnVpnPackage(adminComponent, null, false)
            Log.i(TAG, "Always-on VPN cleared")
            AppLogger.i(LogCategory.SECURITY, TAG, "Always-on VPN cleared")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to clear Always-On VPN", e)
            AppLogger.e(LogCategory.SECURITY, TAG, "Failed clearing Always-On VPN", e)
            false
        }
    }

    /**
     * Queries the currently configured Always-On VPN package name.
     */
    fun getAlwaysOnVpnPackage(): String? {
        return try {
            if (isDeviceOwner() || isProfileOwner()) {
                dpm.getAlwaysOnVpnPackage(adminComponent)
            } else {
                null
            }
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Prevents rebooting into Safe Mode (which disables 3rd party apps and VPNs).
     * Requires Device Owner.
     */
    fun setSafeModeBlocked(blocked: Boolean): Boolean {
        if (!isDeviceOwner()) {
            Log.w(TAG, "Cannot configure Safe Mode restriction: Requires Device Owner.")
            return false
        }
        return try {
            if (blocked) {
                dpm.addUserRestriction(adminComponent, UserManager.DISALLOW_SAFE_BOOT)
            } else {
                dpm.clearUserRestriction(adminComponent, UserManager.DISALLOW_SAFE_BOOT)
            }
            Log.i(TAG, "Safe boot blocked status set to: $blocked")
            AppLogger.i(LogCategory.SECURITY, TAG, "DISALLOW_SAFE_BOOT=$blocked")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Error while configuring DISALLOW_SAFE_BOOT", e)
            AppLogger.e(LogCategory.SECURITY, TAG, "Failed configuring DISALLOW_SAFE_BOOT", e)
            false
        }
    }

    /**
     * Checks if Safe Mode boot is currently blocked.
     */
    fun isSafeModeBlocked(): Boolean {
        return try {
            userManager.hasUserRestriction(UserManager.DISALLOW_SAFE_BOOT)
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Blocks tampering with Android 9+ Private DNS (DoT) settings.
     * If the user could change Private DNS, they could bypass local sinkhole DNS filtering.
     * Requires Device Owner.
     */
    fun setPrivateDnsTamperBlocked(blocked: Boolean): Boolean {
        if (!isDeviceOwner()) {
            Log.w(TAG, "Cannot configure Private DNS restriction: Requires Device Owner.")
            return false
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return false
        }
        return try {
            if (blocked) {
                dpm.addUserRestriction(adminComponent, UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
            } else {
                dpm.clearUserRestriction(adminComponent, UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
            }
            Log.i(TAG, "Private DNS configuration blocked status set to: $blocked")
            AppLogger.i(LogCategory.SECURITY, TAG, "DISALLOW_CONFIG_PRIVATE_DNS=$blocked")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Error while configuring DISALLOW_CONFIG_PRIVATE_DNS", e)
            AppLogger.e(LogCategory.SECURITY, TAG, "Failed configuring DISALLOW_CONFIG_PRIVATE_DNS", e)
            false
        }
    }

    /**
     * Checks if Private DNS modification is currently disallowed.
     */
    fun isPrivateDnsTamperBlocked(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return false
        }
        return try {
            userManager.hasUserRestriction(UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
        } catch (e: Exception) {
            false
        }
    }

    private inline fun runPolicyStep(policyName: String, action: () -> Unit): Boolean {
        return try {
            action()
            true
        } catch (t: Throwable) {
            Log.w(TAG, "Policy step failed [$policyName]: ${t.message}", t)
            AppLogger.w(LogCategory.SECURITY, TAG, "DevicePolicy step failed [$policyName]: ${t.javaClass.simpleName}")
            false
        }
    }

    /**
     * Applies full anti-bypass lockdown with per-policy fault isolation so a single
     * OEM policy quirk does not abort the remaining lockdown protections.
     */
    fun applyAntiBypassLockdown(): Boolean {
        if (!isDeviceOwner()) {
            Log.w(TAG, "Cannot apply full lockdown: Device Owner is not granted.")
            return false
        }

        val uninstallOk = runPolicyStep("setUninstallBlocked(true)") {
            dpm.setUninstallBlocked(adminComponent, appContext.packageName, true)
        }
        val alwaysOnOk = runPolicyStep("setAlwaysOnVpnPackage(true)") {
            dpm.setAlwaysOnVpnPackage(adminComponent, appContext.packageName, true)
        }

        val restrictions = buildList {
            add(UserManager.DISALLOW_SAFE_BOOT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                add(UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
            }
            add(UserManager.DISALLOW_CONFIG_VPN)
            add(UserManager.DISALLOW_ADD_USER)
            add(UserManager.DISALLOW_FACTORY_RESET)
            add(UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES)
        }

        var restrictionsApplied = 0
        for (restriction in restrictions) {
            if (runPolicyStep("addUserRestriction($restriction)") {
                    dpm.addUserRestriction(adminComponent, restriction)
                }
            ) {
                restrictionsApplied++
            }
        }

        val anyApplied = uninstallOk || alwaysOnOk || restrictionsApplied > 0
        Log.i(TAG, "Anti-bypass lockdown applied (uninstall=$uninstallOk, alwaysOn=$alwaysOnOk, restrictions=$restrictionsApplied/${restrictions.size})")
        AppLogger.i(LogCategory.SECURITY, TAG, "Applied lockdown (uninstall=$uninstallOk, alwaysOn=$alwaysOnOk, restrictions=$restrictionsApplied/${restrictions.size})")
        return anyApplied
    }

    /**
     * Safely releases anti-bypass lockdown with per-policy fault isolation so one
     * OEM restriction failure never leaves other locks permanently stuck.
     */
    fun releaseAntiBypassLockdown(): Boolean {
        if (!isDeviceOwner()) return false

        val uninstallOk = runPolicyStep("setUninstallBlocked(false)") {
            dpm.setUninstallBlocked(adminComponent, appContext.packageName, false)
        }
        val alwaysOnOk = runPolicyStep("setAlwaysOnVpnPackage(null)") {
            dpm.setAlwaysOnVpnPackage(adminComponent, null, false)
        }

        val restrictions = buildList {
            add(UserManager.DISALLOW_SAFE_BOOT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                add(UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
            }
            add(UserManager.DISALLOW_CONFIG_VPN)
            add(UserManager.DISALLOW_ADD_USER)
            add(UserManager.DISALLOW_FACTORY_RESET)
            add(UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES)
        }

        var restrictionsCleared = 0
        for (restriction in restrictions) {
            if (runPolicyStep("clearUserRestriction($restriction)") {
                    dpm.clearUserRestriction(adminComponent, restriction)
                }
            ) {
                restrictionsCleared++
            }
        }

        val released = uninstallOk && alwaysOnOk
        Log.i(TAG, "Anti-bypass lockdown released (uninstall=$uninstallOk, alwaysOn=$alwaysOnOk, cleared=$restrictionsCleared/${restrictions.size})")
        AppLogger.i(LogCategory.SECURITY, TAG, "Released lockdown (uninstall=$uninstallOk, alwaysOn=$alwaysOnOk, cleared=$restrictionsCleared/${restrictions.size})")
        return released
    }

    /**
     * Fetches current snapshot of all Device Owner & Admin statuses.
     */
    fun getStatus(): DeviceOwnerStatus {
        val isDo = isDeviceOwner()
        val isPo = isProfileOwner()
        val isAdmin = isAdminActive()
        return DeviceOwnerStatus(
            isDeviceOwner = isDo,
            isProfileOwner = isPo,
            isAdminActive = isAdmin,
            isUninstallBlocked = isUninstallBlocked(),
            isSafeModeBlocked = isSafeModeBlocked(),
            isPrivateDnsBlocked = isPrivateDnsTamperBlocked(),
            alwaysOnVpnPackage = getAlwaysOnVpnPackage(),
            adbCommand = getAdbCommand(),
            shizukuCommand = getShizukuCommand()
        )
    }

    /**
     * ADB Shell command to activate Device Owner.
     * Note: Android requires that all other accounts (Google, etc.) are temporarily
     * removed or device is provisioned from factory setup.
     */
    fun getAdbCommand(): String {
        return "adb shell dpm set-device-owner ${appContext.packageName}/${ShieldDeviceAdminReceiver::class.java.name}"
    }

    /**
     * Shizuku / root shell command string to provision Device Owner.
     */
    fun getShizukuCommand(): String {
        return "dpm set-device-owner ${appContext.packageName}/${ShieldDeviceAdminReceiver::class.java.name}"
    }

    companion object {
        private const val TAG = "DeviceAdminManager"
    }
}

/**
 * Snapshot model of device policy enforcement state.
 */
data class DeviceOwnerStatus(
    val isDeviceOwner: Boolean,
    val isProfileOwner: Boolean,
    val isAdminActive: Boolean,
    val isUninstallBlocked: Boolean,
    val isSafeModeBlocked: Boolean,
    val isPrivateDnsBlocked: Boolean,
    val alwaysOnVpnPackage: String?,
    val adbCommand: String,
    val shizukuCommand: String
)
