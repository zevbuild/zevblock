package com.zevbuild.zevblock.core.security

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import android.util.Log
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.max

/**
 * TamperLockManager handles:
 * 1. RFC 6238 TOTP verification with replay protection & brute-force lockout.
 * 2. Android Keystore-backed encryption for partner secrets and device integrity keys.
 * 3. Monotonic-clock tamper-proof cooldown timers with constant-time HMAC validation.
 * 4. Temporary partner-authorized bypass windows that fail closed on any integrity corruption.
 */
class TamperLockManager(context: Context) {

    private val appContext: Context = context.applicationContext
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    init {
        AppLogger.init(appContext)
        migrateLegacyPlaintextStorage()
    }

    // =========================================================================
    // SECTION 1: RFC 6238 TOTP ENGINE (Accountability Partner)
    // =========================================================================

    /**
     * Verifies a 6-digit candidate code against the partner's TOTP secret.
     * Features:
     * - Lockout-first check: Never records attempts or extends lockout while already locked out.
     * - Replay-resistant: Rejects any code matching an already accepted time step.
     * - Brute-force throttling: Enforces temporary lockouts after repeated failed attempts.
     * - Clock skew tolerant: Allows ±1 step (±30s) without accepting stale steps.
     * - Constant-time comparison: Prevents timing side-channel leaks.
     * - Zero-leak logging: Never prints secret keys or submitted OTP codes to logs.
     */
    @Synchronized
    fun verifyPartnerTotp(candidateCode: String): Boolean {
        // 1. Check lockout BEFORE validating/recording malformed attempts
        val lockoutRemainingMs = getLockoutRemainingMs()
        if (lockoutRemainingMs > 0L) {
            Log.w(TAG, "Partner TOTP rejected: temporarily locked out for ${lockoutRemainingMs / 1000}s.")
            AppLogger.w(LogCategory.SECURITY, TAG, "Partner TOTP attempt rejected during active lockout")
            return false
        }

        if (!isPartnerConfigured()) {
            Log.w(TAG, "Partner TOTP verification failed: no partner secret paired.")
            return false
        }

        // 2. Enforce strict 6-digit formatting
        val trimmed = candidateCode.trim()
        if (trimmed.length != 6 || !trimmed.all { it.isDigit() }) {
            Log.w(TAG, "Partner TOTP rejected: input must be strictly 6 numeric digits.")
            recordFailedAttempt()
            return false
        }

        val secret = getPartnerSecret()
        if (secret.isNullOrBlank()) {
            Log.e(TAG, "Partner TOTP verification failed closed: secret unavailable or Keystore corrupted.")
            AppLogger.e(LogCategory.SECURITY, TAG, "Partner TOTP failed closed: secret decryption unavailable")
            return false
        }

        val currentEpochSeconds = System.currentTimeMillis() / 1000L
        val currentStep = currentEpochSeconds / TOTP_TIME_STEP_SECONDS
        val lastAcceptedStep = prefs.getLong(KEY_LAST_ACCEPTED_STEP, -1L)

        // Test step offsets in priority order: current (0), preceding (-1), succeeding (+1)
        val candidateOffsets = listOf(0L, -1L, 1L)

        for (stepOffset in candidateOffsets) {
            val step = currentStep + stepOffset

            // Replay protection: Step must be strictly greater than the last consumed step
            if (step <= lastAcceptedStep) {
                continue
            }

            val expectedCode = generateTotpCodeForStep(secret, step)
            if (expectedCode.length == 6 && isConstantTimeEqual(expectedCode, trimmed)) {
                // Successfully authenticated! Atomically commit the consumed step and reset failed attempts
                prefs.edit()
                    .putLong(KEY_LAST_ACCEPTED_STEP, step)
                    .putBoolean(KEY_PAIRING_CONFIRMED, true)
                    .putInt(KEY_FAILED_ATTEMPTS, 0)
                    .putLong(KEY_LOCKOUT_REMAINING, 0L)
                    .putLong(KEY_LOCKOUT_LAST_ELAPSED, 0L)
                    .putLong(KEY_LOCKOUT_LAST_WALL, 0L)
                    .putLong(KEY_LOCKOUT_UNTIL_ELAPSED, 0L)
                    .putLong(KEY_LOCKOUT_UNTIL_WALL, 0L)
                    .commit()

                Log.i(TAG, "Partner TOTP successfully verified and step $step consumed (replay-locked).")
                AppLogger.i(LogCategory.SECURITY, TAG, "Partner TOTP verified (step=$step)")
                return true
            }
        }

        Log.w(TAG, "Partner TOTP verification failed for input code.")
        AppLogger.w(LogCategory.SECURITY, TAG, "Partner TOTP verification failed")
        recordFailedAttempt()
        return false
    }

    /**
     * Checks if TOTP verification is currently throttled / locked out.
     * Uses monotonic delta tracking with reboot detection so uptime from before a reboot
     * can never produce multi-day lockouts.
     */
    @Synchronized
    fun getLockoutRemainingMs(): Long {
        val nowElapsed = SystemClock.elapsedRealtime()
        val nowWall = System.currentTimeMillis()

        if (prefs.contains(KEY_LOCKOUT_REMAINING)) {
            var remaining = prefs.getLong(KEY_LOCKOUT_REMAINING, 0L)
            if (remaining <= 0L) {
                return 0L
            }
            remaining = remaining.coerceAtMost(MAX_LOCKOUT_DURATION_MS)
            val lastElapsed = prefs.getLong(KEY_LOCKOUT_LAST_ELAPSED, nowElapsed)
            val lastWall = prefs.getLong(KEY_LOCKOUT_LAST_WALL, nowWall)

            if (nowElapsed < lastElapsed) {
                val deltaWall = nowWall - lastWall
                if (deltaWall in 1..MAX_SANE_WALL_CLOCK_JUMP_MS) {
                    remaining = max(0L, remaining - deltaWall)
                }
            } else {
                val deltaElapsed = nowElapsed - lastElapsed
                remaining = max(0L, remaining - deltaElapsed)
            }

            if (remaining <= 0L) {
                clearLockoutState()
                return 0L
            }

            prefs.edit()
                .putLong(KEY_LOCKOUT_REMAINING, remaining)
                .putLong(KEY_LOCKOUT_LAST_ELAPSED, nowElapsed)
                .putLong(KEY_LOCKOUT_LAST_WALL, nowWall)
                .apply()
            return remaining
        }

        // Legacy fallback for pre-migration lockout state
        val lockoutElapsed = prefs.getLong(KEY_LOCKOUT_UNTIL_ELAPSED, 0L)
        val lockoutWall = prefs.getLong(KEY_LOCKOUT_UNTIL_WALL, 0L)
        if (lockoutElapsed <= 0L && lockoutWall <= 0L) return 0L

        val rawElapsedRemaining = max(0L, lockoutElapsed - nowElapsed)
        val remainingWall = max(0L, lockoutWall - nowWall).coerceAtMost(MAX_LOCKOUT_DURATION_MS)
        val remaining = if (rawElapsedRemaining <= MAX_LOCKOUT_DURATION_MS) {
            max(rawElapsedRemaining, remainingWall)
        } else {
            // Rebooted after multi-day uptime: never trust stale pre-reboot elapsed timestamp
            remainingWall
        }

        if (remaining <= 0L) {
            clearLockoutState()
            return 0L
        }

        // Migrate into reboot-safe remaining tracker
        prefs.edit()
            .putLong(KEY_LOCKOUT_REMAINING, remaining)
            .putLong(KEY_LOCKOUT_LAST_ELAPSED, nowElapsed)
            .putLong(KEY_LOCKOUT_LAST_WALL, nowWall)
            .apply()
        return remaining
    }

    private fun clearLockoutState() {
        prefs.edit()
            .putLong(KEY_LOCKOUT_REMAINING, 0L)
            .putLong(KEY_LOCKOUT_LAST_ELAPSED, 0L)
            .putLong(KEY_LOCKOUT_LAST_WALL, 0L)
            .putLong(KEY_LOCKOUT_UNTIL_ELAPSED, 0L)
            .putLong(KEY_LOCKOUT_UNTIL_WALL, 0L)
            .apply()
    }

    private fun recordFailedAttempt() {
        val attempts = prefs.getInt(KEY_FAILED_ATTEMPTS, 0) + 1
        val editor = prefs.edit().putInt(KEY_FAILED_ATTEMPTS, attempts)

        val nowElapsed = SystemClock.elapsedRealtime()
        val nowWall = System.currentTimeMillis()

        val lockoutDurationMs = when {
            attempts >= 15 -> MAX_LOCKOUT_DURATION_MS // 15 minutes lockout
            attempts >= 10 -> 5 * 60 * 1000L          // 5 minutes lockout
            attempts >= 5 -> 30 * 1000L               // 30 seconds throttle
            else -> 0L
        }

        if (lockoutDurationMs > 0L) {
            editor.putLong(KEY_LOCKOUT_REMAINING, lockoutDurationMs)
            editor.putLong(KEY_LOCKOUT_LAST_ELAPSED, nowElapsed)
            editor.putLong(KEY_LOCKOUT_LAST_WALL, nowWall)
            editor.putLong(KEY_LOCKOUT_UNTIL_ELAPSED, nowElapsed + lockoutDurationMs)
            editor.putLong(KEY_LOCKOUT_UNTIL_WALL, nowWall + lockoutDurationMs)
            Log.w(TAG, "Repeated invalid TOTP attempts ($attempts); lockout engaged for ${lockoutDurationMs / 1000}s")
            AppLogger.w(LogCategory.SECURITY, TAG, "TOTP lockout engaged for ${lockoutDurationMs / 1000}s after $attempts failed attempts")
        }
        editor.commit()
    }

    /**
     * Generates a new cryptographically secure 160-bit Base32 secret key,
     * encrypts it using Android Keystore, and returns the Base32 string.
     */
    @Synchronized
    fun setupNewPartnerSecret(): String {
        val randomBytes = ByteArray(20) // 160 bits (recommended for SHA1 HMAC)
        SecureRandom().nextBytes(randomBytes)
        val base32Secret = Base32.encode(randomBytes)
        val saved = savePartnerSecret(base32Secret)
        if (!saved) {
            throw IllegalStateException("Failed to encrypt partner secret in Keystore")
        }
        prefs.edit()
            .putBoolean(KEY_PAIRING_CONFIRMED, false)
            .remove(KEY_LAST_ACCEPTED_STEP)
            .putInt(KEY_FAILED_ATTEMPTS, 0)
            .putLong(KEY_LOCKOUT_REMAINING, 0L)
            .putLong(KEY_LOCKOUT_LAST_ELAPSED, 0L)
            .putLong(KEY_LOCKOUT_LAST_WALL, 0L)
            .putLong(KEY_LOCKOUT_UNTIL_ELAPSED, 0L)
            .putLong(KEY_LOCKOUT_UNTIL_WALL, 0L)
            .commit()
        Log.i(TAG, "Generated and stored new accountability partner TOTP secret (Keystore-encrypted)")
        AppLogger.i(LogCategory.SECURITY, TAG, "Generated new Keystore-encrypted partner secret")
        return base32Secret
    }

    /**
     * Returns true if an encrypted or legacy partner secret is stored in preferences,
     * regardless of whether Keystore decryption currently succeeds (fail-closed check).
     */
    @Synchronized
    fun hasEncryptedPartnerSecret(): Boolean {
        return prefs.contains(KEY_PARTNER_SECRET_ENCRYPTED) ||
            prefs.contains(KEY_PARTNER_SECRET_LEGACY)
    }

    /**
     * Returns true when a partner lock has been configured (even if Keystore decryption fails).
     * UI and service gates MUST use this instead of `getPartnerSecret() != null` so Keystore
     * corruption fails CLOSED.
     */
    @Synchronized
    fun isPartnerConfigured(): Boolean = hasEncryptedPartnerSecret()

    /**
     * Returns true if a partner secret exists on disk but Keystore decryption failed.
     */
    @Synchronized
    fun isPartnerKeyCorrupted(): Boolean {
        return hasEncryptedPartnerSecret() && getPartnerSecret() == null
    }

    /**
     * Returns whether partner pairing has been verified or was active from an existing installation.
     */
    @Synchronized
    fun isPairingConfirmed(): Boolean {
        if (!isPartnerConfigured()) return false
        if (prefs.contains(KEY_PAIRING_CONFIRMED)) {
            return prefs.getBoolean(KEY_PAIRING_CONFIRMED, false)
        }
        // Existing paired users upgrading from earlier versions default to locked/confirmed
        return true
    }

    @Synchronized
    fun markPairingConfirmed(confirmed: Boolean) {
        prefs.edit().putBoolean(KEY_PAIRING_CONFIRMED, confirmed).commit()
    }

    @Synchronized
    fun getFailedAttemptsCount(): Int {
        return prefs.getInt(KEY_FAILED_ATTEMPTS, 0)
    }

    /**
     * Retrieves the active partner Base32 secret by decrypting it from the Keystore,
     * or returns null if not paired / decryption fails (fail closed).
     */
    @Synchronized
    fun getPartnerSecret(): String? {
        val encryptedPayload = prefs.getString(KEY_PARTNER_SECRET_ENCRYPTED, null)
        if (encryptedPayload != null) {
            val decrypted = CryptoKeyManager.decrypt(encryptedPayload)
            if (decrypted == null) {
                Log.e(TAG, "CRITICAL: Failed to decrypt partner secret from Keystore! Failing closed.")
                AppLogger.e(LogCategory.SECURITY, TAG, "Partner secret Keystore decryption failed; failing closed")
            }
            return decrypted
        }

        // Check if legacy plaintext secret exists and migrate
        val legacySecret = prefs.getString(KEY_PARTNER_SECRET_LEGACY, null)
        if (!legacySecret.isNullOrBlank()) {
            if (savePartnerSecret(legacySecret)) {
                prefs.edit().remove(KEY_PARTNER_SECRET_LEGACY).commit()
            }
            return legacySecret
        }
        return null
    }

    /**
     * Clears partner pairing secret (only allowed when unlocked).
     */
    @Synchronized
    fun clearPartnerSecret() {
        prefs.edit()
            .remove(KEY_PARTNER_SECRET_ENCRYPTED)
            .remove(KEY_PARTNER_SECRET_LEGACY)
            .remove(KEY_PAIRING_CONFIRMED)
            .remove(KEY_LAST_ACCEPTED_STEP)
            .remove(KEY_FAILED_ATTEMPTS)
            .remove(KEY_LOCKOUT_REMAINING)
            .remove(KEY_LOCKOUT_LAST_ELAPSED)
            .remove(KEY_LOCKOUT_LAST_WALL)
            .remove(KEY_LOCKOUT_UNTIL_ELAPSED)
            .remove(KEY_LOCKOUT_UNTIL_WALL)
            .commit()
        AppLogger.i(LogCategory.SECURITY, TAG, "Partner pairing cleared")
    }

    /**
     * Constructs a standard `otpauth://totp/...` URI for generating QR codes
     * scannable by Google Authenticator, Aegis, Bitwarden, 2FAS, etc.
     */
    fun getPartnerTotpUri(partnerLabel: String = "Accountability Partner"): String? {
        val secret = getPartnerSecret() ?: return null
        val encodedLabel = URLEncoder.encode("ZevBlock:$partnerLabel", "UTF-8")
        val encodedIssuer = URLEncoder.encode("ZevBlock", "UTF-8")
        return "otpauth://totp/$encodedLabel?secret=$secret&issuer=$encodedIssuer&algorithm=SHA1&digits=6&period=30"
    }

    /**
     * RFC 6238 HMAC-SHA1 calculation for a given time step.
     */
    fun generateTotpCodeForStep(base32Secret: String, step: Long): String {
        val keyBytes = Base32.decode(base32Secret)
        if (keyBytes.isEmpty()) {
            Log.w(TAG, "Empty Base32 secret key passed to TOTP generator")
            return ""
        }
        val data = ByteBuffer.allocate(8).putLong(step).array()

        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA1"))
        val hash = mac.doFinal(data)

        // Dynamic truncation (RFC 4226 section 5.4)
        val offset = hash[hash.size - 1].toInt() and 0x0F
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
            ((hash[offset + 1].toInt() and 0xFF) shl 16) or
            ((hash[offset + 2].toInt() and 0xFF) shl 8) or
            (hash[offset + 3].toInt() and 0xFF)

        val otp = binary % 1_000_000
        return String.format(java.util.Locale.US, "%06d", otp)
    }

    private fun savePartnerSecret(secret: String): Boolean {
        val encrypted = CryptoKeyManager.encrypt(secret) ?: return false
        prefs.edit()
            .putString(KEY_PARTNER_SECRET_ENCRYPTED, encrypted)
            .remove(KEY_PARTNER_SECRET_LEGACY)
            .commit()
        return true
    }

    // =========================================================================
    // SECTION 2: MONOTONIC ANTI-TAMPER COOLDOWN TIMER
    // =========================================================================

    /**
     * Starts a cooldown countdown of duration [durationMs].
     * Uses [SystemClock.elapsedRealtime()] (monotonic hardware clock) as primary baseline.
     */
    @Synchronized
    fun startCooldown(durationMs: Long = DEFAULT_COOLDOWN_MS) {
        val nowElapsed = SystemClock.elapsedRealtime()
        val nowWall = System.currentTimeMillis()
        val safeDuration = durationMs.coerceAtLeast(1L)

        prefs.edit()
            .putBoolean(KEY_COOLDOWN_ACTIVE, true)
            .putBoolean(KEY_COOLDOWN_COMPLETED, false)
            .remove(KEY_COOLDOWN_COMPLETED_SIGNATURE)
            .putLong(KEY_COOLDOWN_DURATION, safeDuration)
            .putLong(KEY_COOLDOWN_REMAINING, safeDuration)
            .putLong(KEY_LAST_CHECKED_ELAPSED, nowElapsed)
            .putLong(KEY_LAST_CHECKED_WALL, nowWall)
            .putLong(KEY_COOLDOWN_START_WALL, nowWall)
            .putString(KEY_COOLDOWN_SIGNATURE, createCooldownSignature(safeDuration, safeDuration, nowElapsed, nowWall))
            .commit()

        Log.i(TAG, "Anti-tamper cooldown timer started: duration=$safeDuration ms")
        AppLogger.i(LogCategory.SECURITY, TAG, "Cooldown started (durationMs=$safeDuration, purpose=${getCooldownPurpose()})")
    }

    /**
     * Returns remaining milliseconds on the cooldown timer.
     * Correctly handles sleep, deep-idle, and detects system clock manipulations.
     */
    @Synchronized
    fun getRemainingCooldownMs(): Long {
        if (!isCooldownActive()) return 0L

        // Validate integrity signature & state bounds
        if (!verifyCooldownSignature()) {
            if (!isPartnerConfigured()) {
                Log.w(TAG, "Corrupted cooldown state cleared because no partner is configured.")
                AppLogger.w(LogCategory.SECURITY, TAG, "Cleared corrupted cooldown state (unpaired)")
                cancelCooldown()
                return 0L
            }
            Log.e(TAG, "Cooldown integrity check failed! Resetting to signed safety cooldown.")
            AppLogger.e(LogCategory.SECURITY, TAG, "Cooldown integrity check failed; resetting to signed safety cooldown")
            startCooldown(DEFAULT_COOLDOWN_MS)
            return DEFAULT_COOLDOWN_MS
        }

        val nowElapsed = SystemClock.elapsedRealtime()
        val nowWall = System.currentTimeMillis()

        val lastElapsed = prefs.getLong(KEY_LAST_CHECKED_ELAPSED, nowElapsed)
        val lastWall = prefs.getLong(KEY_LAST_CHECKED_WALL, nowWall)
        var remaining = prefs.getLong(KEY_COOLDOWN_REMAINING, 0L)

        if (nowElapsed < lastElapsed) {
            // Monotonic clock reset indicates device was rebooted.
            val deltaWall = nowWall - lastWall
            if (deltaWall in 1..MAX_SANE_WALL_CLOCK_JUMP_MS) {
                remaining = max(0L, remaining - deltaWall)
                Log.i(TAG, "Reboot detected. Deducted $deltaWall ms of offline wall time.")
            } else if (deltaWall < 0) {
                Log.w(TAG, "System clock rollback detected! Zero time credited.")
            }
        } else {
            val deltaElapsed = nowElapsed - lastElapsed
            remaining = max(0L, remaining - deltaElapsed)
        }

        if (remaining <= 0L) {
            markCooldownCompleted()
            return 0L
        }

        val duration = prefs.getLong(KEY_COOLDOWN_DURATION, DEFAULT_COOLDOWN_MS)
        prefs.edit()
            .putLong(KEY_COOLDOWN_REMAINING, remaining)
            .putLong(KEY_LAST_CHECKED_ELAPSED, nowElapsed)
            .putLong(KEY_LAST_CHECKED_WALL, nowWall)
            .putString(KEY_COOLDOWN_SIGNATURE, createCooldownSignature(duration, remaining, nowElapsed, nowWall))
            .apply()

        return remaining
    }

    fun isCooldownActive(): Boolean {
        return prefs.getBoolean(KEY_COOLDOWN_ACTIVE, false)
    }

    @Synchronized
    fun isCooldownFinished(): Boolean {
        if (!prefs.getBoolean(KEY_COOLDOWN_COMPLETED, false)) {
            return false
        }
        if (!verifyCooldownCompletedSignature()) {
            Log.e(TAG, "Completed cooldown signature invalid/missing! Rejecting forged unlock.")
            AppLogger.e(LogCategory.SECURITY, TAG, "Completed cooldown HMAC verification failed; clearing")
            cancelCooldown()
            return false
        }
        return true
    }

    @Synchronized
    fun cancelCooldown() {
        prefs.edit()
            .putBoolean(KEY_COOLDOWN_ACTIVE, false)
            .putBoolean(KEY_COOLDOWN_COMPLETED, false)
            .putLong(KEY_COOLDOWN_REMAINING, 0L)
            .remove(KEY_COOLDOWN_SIGNATURE)
            .remove(KEY_COOLDOWN_COMPLETED_SIGNATURE)
            .remove(KEY_COOLDOWN_PURPOSE)
            .commit()
        Log.i(TAG, "Cooldown timer cancelled")
        AppLogger.i(LogCategory.SECURITY, TAG, "Cooldown cancelled")
    }

    @Synchronized
    fun setCooldownPurpose(purpose: String) {
        if (prefs.getBoolean(KEY_COOLDOWN_COMPLETED, false) && verifyCooldownCompletedSignature()) {
            // Do not allow changing purpose after a cooldown completion has already been sealed
            return
        }
        prefs.edit().putString(KEY_COOLDOWN_PURPOSE, purpose).apply()
    }

    @Synchronized
    fun getCooldownPurpose(): String {
        return prefs.getString(KEY_COOLDOWN_PURPOSE, COOLDOWN_PURPOSE_UNLOCK) ?: COOLDOWN_PURPOSE_UNLOCK
    }

    /**
     * Atomically consumes a completed cooldown authorization (only succeeds if integrity-verified
     * cooldown reached zero) so a single timed delay grants one unlock action.
     */
    @Synchronized
    fun consumeCompletedCooldown(): Boolean {
        if (!isCooldownFinished()) return false
        val purpose = getCooldownPurpose()
        prefs.edit()
            .putBoolean(KEY_COOLDOWN_ACTIVE, false)
            .putBoolean(KEY_COOLDOWN_COMPLETED, false)
            .putLong(KEY_COOLDOWN_REMAINING, 0L)
            .remove(KEY_COOLDOWN_SIGNATURE)
            .remove(KEY_COOLDOWN_COMPLETED_SIGNATURE)
            .remove(KEY_COOLDOWN_PURPOSE)
            .commit()
        AppLogger.i(LogCategory.SECURITY, TAG, "Consumed completed cooldown (purpose=$purpose)")
        return true
    }

    @Synchronized
    private fun markCooldownCompleted() {
        val purpose = getCooldownPurpose()
        val duration = prefs.getLong(KEY_COOLDOWN_DURATION, DEFAULT_COOLDOWN_MS)
        val startWall = prefs.getLong(KEY_COOLDOWN_START_WALL, 0L)
        val completedSig = createCooldownCompletedSignature(purpose, duration, startWall)
        prefs.edit()
            .putBoolean(KEY_COOLDOWN_ACTIVE, false)
            .putBoolean(KEY_COOLDOWN_COMPLETED, true)
            .putLong(KEY_COOLDOWN_REMAINING, 0L)
            .putString(KEY_COOLDOWN_COMPLETED_SIGNATURE, completedSig)
            .commit()
        Log.i(TAG, "Cooldown timer reached 0: Unlock authorized.")
        AppLogger.i(LogCategory.SECURITY, TAG, "Cooldown completed and sealed (purpose=$purpose)")
    }

    // =========================================================================
    // SECTION 2B: TEMPORARY BYPASS MANAGER (Partner TOTP Authorized)
    // =========================================================================

    @Synchronized
    fun activateBypassWithTotp(totpCode: String, durationMs: Long): Boolean {
        if (!verifyPartnerTotp(totpCode)) {
            Log.w(TAG, "Cannot activate bypass: invalid or replayed partner TOTP code.")
            return false
        }
        startTemporaryBypass(durationMs)
        return true
    }

    @Synchronized
    fun startTemporaryBypass(durationMs: Long) {
        val nowElapsed = SystemClock.elapsedRealtime()
        val nowWall = System.currentTimeMillis()
        val safeDuration = durationMs.coerceIn(1L, MAX_BYPASS_DURATION_MS)

        prefs.edit()
            .putBoolean(KEY_BYPASS_ACTIVE, true)
            .putLong(KEY_BYPASS_DURATION, safeDuration)
            .putLong(KEY_BYPASS_REMAINING, safeDuration)
            .putLong(KEY_BYPASS_LAST_ELAPSED, nowElapsed)
            .putLong(KEY_BYPASS_LAST_WALL, nowWall)
            .putString(KEY_BYPASS_SIGNATURE, createBypassSignature(safeDuration, safeDuration, nowElapsed, nowWall))
            .commit()

        cachedBypassActive = true
        Log.i(TAG, "Temporary bypass activated for $safeDuration ms")
        AppLogger.i(LogCategory.SECURITY, TAG, "Temporary bypass started (durationMs=$safeDuration)")
    }

    @Synchronized
    fun getRemainingBypassMs(): Long {
        if (!prefs.getBoolean(KEY_BYPASS_ACTIVE, false)) {
            cachedBypassActive = false
            return 0L
        }

        if (!verifyBypassSignature()) {
            Log.e(TAG, "Bypass signature validation failed! Cancelling bypass.")
            AppLogger.e(LogCategory.SECURITY, TAG, "Bypass HMAC verification failed; cancelling bypass")
            cancelTemporaryBypass()
            return 0L
        }

        val nowElapsed = SystemClock.elapsedRealtime()
        val nowWall = System.currentTimeMillis()

        val lastElapsed = prefs.getLong(KEY_BYPASS_LAST_ELAPSED, nowElapsed)
        val lastWall = prefs.getLong(KEY_BYPASS_LAST_WALL, nowWall)
        var remaining = prefs.getLong(KEY_BYPASS_REMAINING, 0L)

        if (nowElapsed < lastElapsed) {
            val deltaWall = nowWall - lastWall
            if (deltaWall in 1..MAX_SANE_WALL_CLOCK_JUMP_MS) {
                remaining = max(0L, remaining - deltaWall)
            } else if (deltaWall < 0) {
                remaining = 0L
            }
        } else {
            val deltaElapsed = nowElapsed - lastElapsed
            remaining = max(0L, remaining - deltaElapsed)
        }

        if (remaining <= 0L) {
            cancelTemporaryBypass()
            return 0L
        }

        val duration = prefs.getLong(KEY_BYPASS_DURATION, remaining)
        prefs.edit()
            .putLong(KEY_BYPASS_REMAINING, remaining)
            .putLong(KEY_BYPASS_LAST_ELAPSED, nowElapsed)
            .putLong(KEY_BYPASS_LAST_WALL, nowWall)
            .putString(KEY_BYPASS_SIGNATURE, createBypassSignature(duration, remaining, nowElapsed, nowWall))
            .apply()

        cachedBypassActive = true
        return remaining
    }

    /**
     * Checks whether temporary bypass is currently active AND cryptographically valid AND unexpired.
     * Automatically cancels expired or tampered bypass windows even if MainActivity is closed.
     */
    @Synchronized
    fun isBypassActive(): Boolean {
        if (!prefs.getBoolean(KEY_BYPASS_ACTIVE, false)) {
            cachedBypassActive = false
            return false
        }
        return getRemainingBypassMs() > 0L
    }

    @Synchronized
    fun cancelTemporaryBypass() {
        prefs.edit()
            .putBoolean(KEY_BYPASS_ACTIVE, false)
            .putLong(KEY_BYPASS_REMAINING, 0L)
            .remove(KEY_BYPASS_SIGNATURE)
            .commit()
        cachedBypassActive = false
        Log.i(TAG, "Temporary bypass terminated: protections fully re-engaged.")
        AppLogger.i(LogCategory.SECURITY, TAG, "Temporary bypass terminated")
    }

    private fun createBypassSignature(
        duration: Long,
        remaining: Long,
        lastElapsed: Long,
        lastWall: Long
    ): String {
        val payload = "BYPASS:D:$duration|R:$remaining|E:$lastElapsed|W:$lastWall"
        return hmacSha256Hex(payload)
    }

    private fun verifyBypassSignature(): Boolean {
        val duration = prefs.getLong(KEY_BYPASS_DURATION, -1L)
        val remaining = prefs.getLong(KEY_BYPASS_REMAINING, -1L)
        val lastElapsed = prefs.getLong(KEY_BYPASS_LAST_ELAPSED, -1L)
        val lastWall = prefs.getLong(KEY_BYPASS_LAST_WALL, -1L)
        val storedSig = prefs.getString(KEY_BYPASS_SIGNATURE, null) ?: return false

        // State bounds validation
        if (duration <= 0L || duration > MAX_BYPASS_DURATION_MS) return false
        if (remaining < 0L || remaining > duration) return false
        if (lastElapsed < 0L || lastWall <= 0L) return false

        val computedSig = createBypassSignature(duration, remaining, lastElapsed, lastWall)
        return isConstantTimeEqual(computedSig, storedSig)
    }

    // =========================================================================
    // SECTION 3: CRYPTOGRAPHIC INTEGRITY SEALING
    // =========================================================================

    /**
     * Signs arbitrary domain-scoped data using the device integrity HMAC key.
     */
    @Synchronized
    fun signData(domain: String, data: String): String {
        return hmacSha256Hex("DATA:$domain|$data")
    }

    /**
     * Verifies an HMAC signature created by [signData] using constant-time comparison.
     */
    @Synchronized
    fun verifySignedData(domain: String, data: String, signature: String): Boolean {
        if (signature.isBlank()) return false
        val expected = signData(domain, data)
        return isConstantTimeEqual(expected, signature)
    }

    private fun hmacSha256Hex(payload: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(getOrCreateDeviceKey(), "HmacSHA256"))
        val sig = mac.doFinal(payload.toByteArray(Charsets.UTF_8))
        return sig.joinToString("") { "%02x".format(it) }
    }

    @Synchronized
    private fun getOrCreateDeviceKey(): ByteArray {
        val encryptedKey = prefs.getString(KEY_DEVICE_INTEGRITY_KEY_ENCRYPTED, null)
        if (encryptedKey != null) {
            val decrypted = CryptoKeyManager.decryptBytes(encryptedKey)
            if (decrypted != null && decrypted.size == 32) {
                return decrypted
            }
            Log.e(TAG, "Corrupt device integrity key; regenerating new hardware key.")
            AppLogger.e(LogCategory.SECURITY, TAG, "Device integrity key unreadable; regenerating")
        }

        // Migrate legacy plaintext key if found
        val legacyHex = prefs.getString(KEY_DEVICE_INTEGRITY_KEY_LEGACY, null)
        if (legacyHex != null && legacyHex.length == 64) {
            val keyBytes = legacyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            if (saveDeviceKey(keyBytes)) {
                prefs.edit().remove(KEY_DEVICE_INTEGRITY_KEY_LEGACY).commit()
            }
            return keyBytes
        }

        // Generate brand new 256-bit secure key
        val newKey = ByteArray(32)
        SecureRandom().nextBytes(newKey)
        saveDeviceKey(newKey)
        return newKey
    }

    private fun saveDeviceKey(key: ByteArray): Boolean {
        val encrypted = CryptoKeyManager.encryptBytes(key) ?: return false
        prefs.edit()
            .putString(KEY_DEVICE_INTEGRITY_KEY_ENCRYPTED, encrypted)
            .remove(KEY_DEVICE_INTEGRITY_KEY_LEGACY)
            .commit()
        return true
    }

    private fun createCooldownSignature(
        duration: Long,
        remaining: Long,
        lastElapsed: Long,
        lastWall: Long
    ): String {
        val payload = "D:$duration|R:$remaining|E:$lastElapsed|W:$lastWall"
        return hmacSha256Hex(payload)
    }

    private fun verifyCooldownSignature(): Boolean {
        val duration = prefs.getLong(KEY_COOLDOWN_DURATION, -1L)
        val remaining = prefs.getLong(KEY_COOLDOWN_REMAINING, -1L)
        val lastElapsed = prefs.getLong(KEY_LAST_CHECKED_ELAPSED, -1L)
        val lastWall = prefs.getLong(KEY_LAST_CHECKED_WALL, -1L)
        val storedSig = prefs.getString(KEY_COOLDOWN_SIGNATURE, null) ?: return false

        // State bounds validation
        if (duration <= 0L || duration > 30 * 86_400_000L) return false
        if (remaining < 0L || remaining > duration) return false
        if (lastElapsed < 0L || lastWall <= 0L) return false

        val computedSig = createCooldownSignature(duration, remaining, lastElapsed, lastWall)
        return isConstantTimeEqual(computedSig, storedSig)
    }

    private fun createCooldownCompletedSignature(
        purpose: String,
        duration: Long,
        startWall: Long
    ): String {
        val payload = "COOLDOWN_DONE:P:$purpose|D:$duration|S:$startWall"
        return hmacSha256Hex(payload)
    }

    private fun verifyCooldownCompletedSignature(): Boolean {
        val storedSig = prefs.getString(KEY_COOLDOWN_COMPLETED_SIGNATURE, null) ?: return false
        val purpose = getCooldownPurpose()
        val duration = prefs.getLong(KEY_COOLDOWN_DURATION, -1L)
        val startWall = prefs.getLong(KEY_COOLDOWN_START_WALL, -1L)
        if (duration <= 0L || startWall <= 0L) return false

        val expectedSig = createCooldownCompletedSignature(purpose, duration, startWall)
        return isConstantTimeEqual(expectedSig, storedSig)
    }

    private fun isConstantTimeEqual(a: String, b: String): Boolean {
        val bytesA = a.toByteArray(Charsets.UTF_8)
        val bytesB = b.toByteArray(Charsets.UTF_8)
        return MessageDigest.isEqual(bytesA, bytesB)
    }

    private fun migrateLegacyPlaintextStorage() {
        // Migrate partner secret
        val legacySecret = prefs.getString(KEY_PARTNER_SECRET_LEGACY, null)
        if (!legacySecret.isNullOrBlank() && !prefs.contains(KEY_PARTNER_SECRET_ENCRYPTED)) {
            Log.i(TAG, "Migrating legacy plaintext partner secret into Keystore-backed encryption...")
            savePartnerSecret(legacySecret)
        }

        // Migrate device key
        val legacyKey = prefs.getString(KEY_DEVICE_INTEGRITY_KEY_LEGACY, null)
        if (!legacyKey.isNullOrBlank() && !prefs.contains(KEY_DEVICE_INTEGRITY_KEY_ENCRYPTED)) {
            Log.i(TAG, "Migrating legacy plaintext device key into Keystore-backed encryption...")
            val keyBytes = legacyKey.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            saveDeviceKey(keyBytes)
        }
    }

    // =========================================================================
    // SECTION 4: RFC 4648 BASE32 ENCODER / DECODER
    // =========================================================================

    object Base32 {
        private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        private val DECODE_TABLE = IntArray(128) { -1 }

        init {
            for (i in ALPHABET.indices) {
                DECODE_TABLE[ALPHABET[i].code] = i
                val lower = ALPHABET[i].lowercaseChar().code
                if (lower < 128) {
                    DECODE_TABLE[lower] = i
                }
            }
        }

        fun encode(data: ByteArray): String {
            val sb = java.lang.StringBuilder()
            var buffer = 0
            var bitsLeft = 0

            for (b in data) {
                buffer = (buffer shl 8) or (b.toInt() and 0xFF)
                bitsLeft += 8
                while (bitsLeft >= 5) {
                    val index = (buffer shr (bitsLeft - 5)) and 0x1F
                    bitsLeft -= 5
                    sb.append(ALPHABET[index])
                }
            }

            if (bitsLeft > 0) {
                val index = (buffer shl (5 - bitsLeft)) and 0x1F
                sb.append(ALPHABET[index])
            }

            return sb.toString()
        }

        fun decode(encoded: String): ByteArray {
            val clean = encoded.trim().replace("-", "").replace(" ", "").uppercase()
            val out = java.io.ByteArrayOutputStream()
            var buffer = 0
            var bitsLeft = 0

            for (ch in clean) {
                val code = ch.code
                if (code >= 128 || DECODE_TABLE[code] < 0) continue
                val value = DECODE_TABLE[code]
                buffer = (buffer shl 5) or value
                bitsLeft += 5

                if (bitsLeft >= 8) {
                    val b = (buffer shr (bitsLeft - 8)) and 0xFF
                    bitsLeft -= 8
                    out.write(b)
                }
            }

            return out.toByteArray()
        }
    }

    companion object {
        private const val TAG = "TamperLockManager"
        private const val PREFS_NAME = "shieldguard_tamper_lock"

        private const val TOTP_TIME_STEP_SECONDS = 30L
        const val DEFAULT_COOLDOWN_MS = 300_000L // 5 minutes default
        const val COOLDOWN_1_HOUR_MS = 3_600_000L
        const val COOLDOWN_24_HOURS_MS = 86_400_000L

        const val BYPASS_15_MIN_MS = 15 * 60 * 1000L
        const val BYPASS_30_MIN_MS = 30 * 60 * 1000L
        const val BYPASS_1_HOUR_MS = 60 * 60 * 1000L
        private const val MAX_BYPASS_DURATION_MS = 24 * 3_600_000L

        private const val MAX_LOCKOUT_DURATION_MS = 15 * 60 * 1000L
        private const val MAX_SANE_WALL_CLOCK_JUMP_MS = 7 * 24 * 3600 * 1000L // 7 days

        // Preference keys
        private const val KEY_PARTNER_SECRET_LEGACY = "partner_totp_secret"
        private const val KEY_PARTNER_SECRET_ENCRYPTED = "partner_totp_secret_enc"
        private const val KEY_PAIRING_CONFIRMED = "partner_pairing_confirmed"
        private const val KEY_LAST_ACCEPTED_STEP = "totp_last_accepted_step"
        private const val KEY_FAILED_ATTEMPTS = "totp_failed_attempts"
        private const val KEY_LOCKOUT_REMAINING = "totp_lockout_remaining"
        private const val KEY_LOCKOUT_LAST_ELAPSED = "totp_lockout_last_elapsed"
        private const val KEY_LOCKOUT_LAST_WALL = "totp_lockout_last_wall"
        private const val KEY_LOCKOUT_UNTIL_ELAPSED = "totp_lockout_until_elapsed"
        private const val KEY_LOCKOUT_UNTIL_WALL = "totp_lockout_until_wall"

        private const val KEY_COOLDOWN_ACTIVE = "cooldown_active"
        private const val KEY_COOLDOWN_COMPLETED = "cooldown_completed"
        private const val KEY_COOLDOWN_COMPLETED_SIGNATURE = "cooldown_completed_signature"
        private const val KEY_COOLDOWN_PURPOSE = "cooldown_purpose"

        const val COOLDOWN_PURPOSE_UNLOCK = "unlock_settings"
        const val COOLDOWN_PURPOSE_PAUSE_VPN = "pause_vpn"
        const val COOLDOWN_PURPOSE_UNPAIR = "unpair_partner"
        const val COOLDOWN_PURPOSE_RELEASE_LOCKDOWN = "release_lockdown"
        private const val KEY_COOLDOWN_DURATION = "cooldown_duration"
        private const val KEY_COOLDOWN_REMAINING = "cooldown_remaining"
        private const val KEY_COOLDOWN_START_WALL = "cooldown_start_wall"
        private const val KEY_LAST_CHECKED_ELAPSED = "cooldown_last_elapsed"
        private const val KEY_LAST_CHECKED_WALL = "cooldown_last_wall"
        private const val KEY_COOLDOWN_SIGNATURE = "cooldown_signature"
        private const val KEY_DEVICE_INTEGRITY_KEY_LEGACY = "device_integrity_key"
        private const val KEY_DEVICE_INTEGRITY_KEY_ENCRYPTED = "device_integrity_key_enc"

        private const val KEY_BYPASS_ACTIVE = "bypass_active"
        private const val KEY_BYPASS_DURATION = "bypass_duration"
        private const val KEY_BYPASS_REMAINING = "bypass_remaining"
        private const val KEY_BYPASS_LAST_ELAPSED = "bypass_last_elapsed"
        private const val KEY_BYPASS_LAST_WALL = "bypass_last_wall"
        private const val KEY_BYPASS_SIGNATURE = "bypass_signature"

        @Volatile
        private var cachedBypassActive: Boolean = false

        fun isBypassActive(context: Context): Boolean {
            val appCtx = context.applicationContext
            val prefs = appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            if (!prefs.getBoolean(KEY_BYPASS_ACTIVE, false)) {
                cachedBypassActive = false
                return false
            }
            return TamperLockManager(appCtx).isBypassActive()
        }
    }
}
