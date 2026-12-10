package com.grandpagimli.secpulse

import android.app.Application
import com.grandpagimli.secpulse.data.AppPrefs
import com.grandpagimli.secpulse.data.repository.ThreatIntelRepository
import com.grandpagimli.secpulse.worker.Notifications
import com.grandpagimli.secpulse.worker.SyncScheduler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class SecPulseApp : Application() {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        Notifications.createChannels(this)
        appScope.launch { runCatching { ThreatIntelRepository(this@SecPulseApp).seedKbIfNeeded() } }
        SyncScheduler.schedule(this, AppPrefs(this).intervalMinutes)
    }
}
