package com.grandpagimli.secpulse.worker

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.grandpagimli.secpulse.MainActivity
import com.grandpagimli.secpulse.R
import com.grandpagimli.secpulse.data.db.ArticleEntity
import com.grandpagimli.secpulse.data.repository.ThreatIntelRepository
import com.grandpagimli.secpulse.domain.ExploitMaturity
import java.util.concurrent.TimeUnit

object Notifications {
    const val CHANNEL_CRITICAL = "CRITICAL_INTEL"
    const val CHANNEL_GENERAL = "GENERAL_FEED"

    fun createChannels(context: Context) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_CRITICAL, "Critical intel", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Actively exploited or public-PoC items matching your watchlist"
                enableVibration(true)
            },
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_GENERAL, "General feed", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Quiet feed updates"
                setSound(null, null)
            },
        )
    }

    fun canPost(context: Context): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
}

object SyncScheduler {
    private const val WORK_NAME = "secpulse-periodic-sync"

    fun schedule(context: Context, minutes: Int) {
        val request = PeriodicWorkRequestBuilder<IntelSyncWorker>(minutes.coerceAtLeast(15).toLong(), TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(WORK_NAME, ExistingPeriodicWorkPolicy.UPDATE, request)
    }
}

class IntelSyncWorker(appContext: Context, params: WorkerParameters) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val repo = ThreatIntelRepository(applicationContext)
        return try {
            repo.seedKbIfNeeded()
            val result = repo.sync()
            notifyNew(repo, result.newArticles)
            Result.success()
        } catch (e: Exception) {
            if (runAttemptCount < 3) Result.retry() else Result.failure()
        }
    }

    private suspend fun notifyNew(repo: ThreatIntelRepository, fresh: List<ArticleEntity>) {
        if (fresh.isEmpty() || !Notifications.canPost(applicationContext)) return
        val keywords = repo.prefs.keywords.map { it.lowercase() }
        val nm = NotificationManagerCompat.from(applicationContext)

        val critical = fresh.filter { a ->
            val m = a.maturityEnum()
            (m == ExploitMaturity.ACTIVE_EXPLOITATION || m == ExploitMaturity.PUBLIC_POC_AVAILABLE) &&
                (keywords.isEmpty() || "${a.title} ${a.summary}".lowercase().let { t -> keywords.any { it in t } })
        }
        critical.take(5).forEach { a ->
            val n = NotificationCompat.Builder(applicationContext, Notifications.CHANNEL_CRITICAL)
                .setSmallIcon(R.drawable.ic_stat_shield)
                .setContentTitle(a.maturityEnum().label + (if (a.cves.isNotBlank()) " · " + a.cveList().first() else ""))
                .setContentText(a.title)
                .setStyle(NotificationCompat.BigTextStyle().bigText(a.title))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setContentIntent(openApp(a.id.hashCode()))
                .build()
            runCatching { nm.notify(a.id.hashCode(), n) }
        }
        repo.markNotified(critical.map { it.id })

        val quiet = fresh.size - critical.size
        if (quiet > 0) {
            val n = NotificationCompat.Builder(applicationContext, Notifications.CHANNEL_GENERAL)
                .setSmallIcon(R.drawable.ic_stat_shield)
                .setContentTitle("SecPulse feed updated")
                .setContentText("$quiet new advisories")
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setSilent(true)
                .setOnlyAlertOnce(true)
                .setAutoCancel(true)
                .setContentIntent(openApp(0))
                .build()
            runCatching { nm.notify(GENERAL_ID, n) }
        }
    }

    private fun openApp(requestCode: Int): PendingIntent = PendingIntent.getActivity(
        applicationContext,
        requestCode,
        Intent(applicationContext, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    companion object {
        private const val GENERAL_ID = 1001
    }
}
