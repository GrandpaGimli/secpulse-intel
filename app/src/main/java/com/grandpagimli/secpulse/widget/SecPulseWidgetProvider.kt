package com.grandpagimli.secpulse.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import com.grandpagimli.secpulse.MainActivity
import com.grandpagimli.secpulse.R
import com.grandpagimli.secpulse.data.db.SecPulseDatabase
import com.grandpagimli.secpulse.intel.TriageStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class SecPulseWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray,
    ) {
        val pending = goAsync()
        val appContext = context.applicationContext
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                updateWidgets(appContext, appWidgetManager, appWidgetIds)
            } finally {
                pending.finish()
            }
        }
    }

    companion object {
        fun refreshAll(context: Context) {
            val mgr = AppWidgetManager.getInstance(context)
            val ids = mgr.getAppWidgetIds(ComponentName(context, SecPulseWidgetProvider::class.java))
            if (ids.isEmpty()) return
            val appContext = context.applicationContext
            CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
                runCatching { updateWidgets(appContext, mgr, ids) }
            }
        }

        private suspend fun updateWidgets(
            context: Context,
            manager: AppWidgetManager,
            ids: IntArray,
        ) {
            val dao = SecPulseDatabase.get(context).dao()
            val clusters = dao.allDigestClusters()
            val triageMap = dao.allTriageStates().associateBy { it.clusterKey }

            val active = clusters.filter { c ->
                val st = triageMap[c.clusterKey]?.status ?: TriageStatus.NEW.name
                st == TriageStatus.NEW.name || st == TriageStatus.INVESTIGATING.name || st == TriageStatus.TRACKING.name
            }
            val flash = active.count { it.alertLane == "FLASH" }
            val bod = active.count { it.forensicTriage }
            val kev = active.count { it.inCisaKev }
            val latest = clusters.maxOfOrNull { it.updatedAt }?.take(16)?.replace("T", " ") ?: "no sync yet"

            val openIntent = PendingIntent.getActivity(
                context,
                9001,
                Intent(context, MainActivity::class.java).addFlags(
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP,
                ),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )

            ids.forEach { id ->
                val views = RemoteViews(context.packageName, R.layout.widget_secpulse).apply {
                    setTextViewText(R.id.widget_counts, "Flash: $flash · BOD: $bod · KEV: $kev")
                    setTextViewText(R.id.widget_updated, "Active: ${active.size} · $latest")
                    setOnClickPendingIntent(R.id.widget_root, openIntent)
                }
                manager.updateAppWidget(id, views)
            }
        }
    }
}
