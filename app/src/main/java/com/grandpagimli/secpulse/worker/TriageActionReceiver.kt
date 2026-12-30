package com.grandpagimli.secpulse.worker

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationManagerCompat
import com.grandpagimli.secpulse.data.db.SecPulseDatabase
import com.grandpagimli.secpulse.data.db.TriageStateEntity
import com.grandpagimli.secpulse.intel.TriageStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class TriageActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION_SET_TRIAGE) return
        val clusterKey = intent.getStringExtra(EXTRA_CLUSTER_KEY) ?: return
        val statusName = intent.getStringExtra(EXTRA_STATUS) ?: return
        val status = runCatching { TriageStatus.valueOf(statusName) }.getOrNull() ?: return
        val fp = intent.getStringExtra(EXTRA_DELTA_FP).orEmpty()
        val rev = intent.getStringExtra(EXTRA_ADVISORY_REV).orEmpty()
        val notifId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, -1)

        if (notifId != -1) {
            NotificationManagerCompat.from(context).cancel(notifId)
        }

        val appContext = context.applicationContext
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val dao = SecPulseDatabase.get(appContext).dao()
                val existing = dao.getTriageState(clusterKey)
                dao.upsertTriageState(
                    TriageStateEntity(
                        clusterKey = clusterKey,
                        status = status.name,
                        savedFingerprint = fp.ifEmpty { existing?.savedFingerprint.orEmpty() },
                        savedAdvisoryRevision = rev.ifEmpty { existing?.savedAdvisoryRevision.orEmpty() },
                        isDeltaEscalated = false,
                        hasTextUpdate = false,
                        analystNotes = existing?.analystNotes.orEmpty(),
                        updatedAtMs = System.currentTimeMillis(),
                    ),
                )
                appContext.getSharedPreferences("secpulse_triage_state_v2", Context.MODE_PRIVATE)
                    .edit()
                    .putString(clusterKey, "${status.name}|$fp")
                    .commit()
                com.grandpagimli.secpulse.widget.SecPulseWidgetProvider.refreshAll(appContext)
            } finally {
                pending.finish()
            }
        }
    }

    companion object {
        const val ACTION_SET_TRIAGE = "com.grandpagimli.secpulse.action.SET_TRIAGE"
        const val EXTRA_CLUSTER_KEY = "cluster_key"
        const val EXTRA_STATUS = "status"
        const val EXTRA_DELTA_FP = "delta_fp"
        const val EXTRA_ADVISORY_REV = "advisory_rev"
        const val EXTRA_NOTIFICATION_ID = "notification_id"
    }
}
