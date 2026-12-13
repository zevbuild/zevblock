package com.zevbuild.zevblock.core.dns

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import com.zevbuild.zevblock.core.diagnostics.AppLogger
import com.zevbuild.zevblock.core.diagnostics.CrashGuardManager
import com.zevbuild.zevblock.core.diagnostics.LogCategory
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Background JobService that executes periodic 24-hour open-source adult filter feed synchronization.
 */
class FilterSyncJobService : JobService() {

    private val scope = CoroutineScope(
        SupervisorJob() + Dispatchers.IO + CrashGuardManager.coroutineExceptionHandler(TAG)
    )

    @Volatile
    private var activeSyncJob: Job? = null

    override fun onStartJob(params: JobParameters?): Boolean {
        val jobParams = params ?: return false
        AppLogger.init(applicationContext)
        OpenSourceFilterManager.init(applicationContext)

        if (!OpenSourceFilterManager.isAutoSyncEnabled(applicationContext)) {
            AppLogger.d(LogCategory.DNS, TAG, "Skipping scheduled filter sync: auto-sync disabled")
            return false
        }

        activeSyncJob?.cancel()
        activeSyncJob = scope.launch {
            try {
                val synced = OpenSourceFilterManager.syncNow(
                    context = applicationContext,
                    bypassWifiCheck = false
                )
                AppLogger.i(LogCategory.DNS, TAG, "Periodic filter sync job finished: success=$synced")
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                AppLogger.e(LogCategory.DNS, TAG, "Periodic filter sync job failed", t)
                CrashGuardManager.recordHandledException("FilterSyncJobService.onStartJob", t, autoRecovered = true)
            } finally {
                jobFinished(jobParams, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        activeSyncJob?.cancel()
        activeSyncJob = null
        return OpenSourceFilterManager.isAutoSyncEnabled(applicationContext)
    }

    override fun onDestroy() {
        activeSyncJob?.cancel()
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "FilterSyncJobService"
        const val JOB_ID = 4102

        fun schedulePeriodicSync(context: Context) {
            val appContext = context.applicationContext
            try {
                if (!OpenSourceFilterManager.isAutoSyncEnabled(appContext)) {
                    cancelPeriodicSync(appContext)
                    return
                }

                val scheduler = appContext.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
                    ?: return
                val wifiOnly = OpenSourceFilterManager.isWifiOnly(appContext)
                val networkType = if (wifiOnly) {
                    JobInfo.NETWORK_TYPE_UNMETERED
                } else {
                    JobInfo.NETWORK_TYPE_ANY
                }

                val existing = scheduler.getPendingJob(JOB_ID)
                @Suppress("DEPRECATION")
                val existingNetworkType = existing?.networkType
                if (existing != null &&
                    existing.isPeriodic &&
                    existing.intervalMillis == OpenSourceFilterManager.SYNC_INTERVAL_MS &&
                    existingNetworkType == networkType &&
                    existing.isPersisted
                ) {
                    return
                }

                val jobInfo = JobInfo.Builder(JOB_ID, ComponentName(appContext, FilterSyncJobService::class.java))
                    .setPeriodic(OpenSourceFilterManager.SYNC_INTERVAL_MS)
                    .setRequiredNetworkType(networkType)
                    .setPersisted(true)
                    .build()

                val scheduled = scheduler.schedule(jobInfo)
                if (scheduled == JobScheduler.RESULT_SUCCESS) {
                    AppLogger.d(LogCategory.DNS, TAG, "Armed 24h periodic filter sync job (wifiOnly=$wifiOnly)")
                } else {
                    AppLogger.w(LogCategory.DNS, TAG, "Failed arming periodic filter sync job: result=$scheduled")
                }
            } catch (t: Throwable) {
                AppLogger.w(LogCategory.DNS, TAG, "Could not schedule filter sync job: ${t.message}")
            }
        }

        fun cancelPeriodicSync(context: Context) {
            try {
                val scheduler = context.applicationContext.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
                    ?: return
                scheduler.cancel(JOB_ID)
                AppLogger.d(LogCategory.DNS, TAG, "Cancelled periodic filter sync job")
            } catch (t: Throwable) {
                AppLogger.w(LogCategory.DNS, TAG, "Could not cancel filter sync job: ${t.message}")
            }
        }
    }
}
