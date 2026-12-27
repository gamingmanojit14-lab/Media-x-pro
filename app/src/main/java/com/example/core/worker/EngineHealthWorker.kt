package com.example.core.worker

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.example.core.runtime.EmbeddedPythonBridge
import java.util.concurrent.TimeUnit

class EngineHealthWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val bridge = EmbeddedPythonBridge(applicationContext)
        val probe = bridge.probeRuntime()
        val output = Data.Builder()
            .putBoolean(KEY_PYTHON_OK, probe.pythonAvailable)
            .putBoolean(KEY_YTDLP_OK, probe.isYtDlpReady)
            .putBoolean(KEY_QUICKJS_OK, probe.isQuickJsReady)
            .putBoolean(KEY_FFMPEG_OK, probe.isFfmpegReady && probe.isFfprobeReady)
            .putString(KEY_YTDLP_VERSION, probe.ytDlpVersion.orEmpty())
            .build()
        return Result.success(output)
    }

    companion object {
        private const val WORK_NAME = "mediax_engine_health_check"
        const val KEY_PYTHON_OK = "python_ok"
        const val KEY_YTDLP_OK = "ytdlp_ok"
        const val KEY_QUICKJS_OK = "quickjs_ok"
        const val KEY_FFMPEG_OK = "ffmpeg_ok"
        const val KEY_YTDLP_VERSION = "ytdlp_version"

        fun schedulePeriodic(context: Context) {
            runCatching {
                val request = PeriodicWorkRequestBuilder<EngineHealthWorker>(12, TimeUnit.HOURS)
                    .build()
                WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                    WORK_NAME,
                    ExistingPeriodicWorkPolicy.KEEP,
                    request,
                )
            }
        }
    }
}
