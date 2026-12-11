package com.grandpagimli.secpulse.intel

import android.content.Context
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.time.LocalDate

enum class SyncCadence(val label: String, val intervalMs: Long) {
    CRITICAL_15M("15m Critical Watch", 15L * 60_000L),
    NORMAL_60M("60m Standard", 60L * 60_000L),
    MANUAL_ONLY("Manual Git Poll", 0L)
}

enum class TriageStatus { NEW, TRACKING, PATCHED, NOT_APPLICABLE }

data class IntelCluster(
    val clusterKey: String,
    val primaryCve: String?,
    val relatedCves: List<String>,
    val headline: String,
    val summary: String,
    val links: List<String>,
    val sources: List<String>,
    val matchedTags: List<String>,
    val isStackRelevant: Boolean,
    val priorityScore: Int,
    val reasonBadges: List<String>,
    val inKev: Boolean,
    val kevDueDate: String?,
    val forensicTriage: Boolean,
    val cwes: List<String>,
    val epssScore: Double,
    val epssDelta: Double,
    val deltaFingerprint: String,
    val updatedAt: String,
    val triageStatus: TriageStatus = TriageStatus.NEW,
    val isDeltaEscalated: Boolean = false
)

data class ThreatIoc(
    val ioc: String,
    val type: String,
    val malware: String,
    val confidence: Int,
    val firstSeen: String
)

data class IntelDigest(
    val generatedAt: String,
    val totalClusters: Int,
    val stackRelevantCount: Int,
    val filteredNoiseCount: Int,
    val clusters: List<IntelCluster>,
    val recentIocs: List<ThreatIoc>
)

data class MorningBriefSummary(
    val emergencyStackHits: List<IntelCluster>,
    val kevDueSoon: List<IntelCluster>,
    val epssSpikes: List<IntelCluster>,
    val totalReviewed: Int,
    val outsideStackMuted: Int,
    val patchedMuted: Int
)

class TriageStateStore(context: Context) {
    private val prefs = context.getSharedPreferences("secpulse_triage_state_v2", Context.MODE_PRIVATE)

    fun applyState(cluster: IntelCluster): IntelCluster {
        val raw = prefs.getString(cluster.clusterKey, null) ?: return cluster
        val parts = raw.split("|", limit = 2)
        val savedStatus = runCatching { TriageStatus.valueOf(parts[0]) }.getOrDefault(TriageStatus.NEW)
        val savedFp = parts.getOrNull(1).orEmpty()

        val deltaChanged = savedFp.isNotEmpty() && savedFp != cluster.deltaFingerprint
        return if (savedStatus == TriageStatus.PATCHED && deltaChanged) {
            setStatus(cluster.clusterKey, TriageStatus.NEW, cluster.deltaFingerprint)
            cluster.copy(
                triageStatus = TriageStatus.NEW,
                isDeltaEscalated = true,
                reasonBadges = listOf("Delta Escalation") + cluster.reasonBadges
            )
        } else {
            cluster.copy(triageStatus = savedStatus)
        }
    }

    fun setStatus(clusterKey: String, status: TriageStatus, deltaFingerprint: String) {
        prefs.edit().putString(clusterKey, "${status.name}|$deltaFingerprint").apply()
    }
}

class GitIntelPoller(
    private val repoOwner: String = "GrandpaGimli",
    private val repoName: String = "secpulse-intel",
    private val branch: String = "main"
) {
    suspend fun pollGitNow(): Result<IntelDigest> = withContext(Dispatchers.IO) {
        runCatching {
            val nonce = System.currentTimeMillis()
            val baseUrl = "https://raw.githubusercontent.com/$repoOwner/$repoName/$branch"

            val manifestText = fetchBytes("$baseUrl/ota/kb_manifest.json?t=$nonce").decodeToString()
            val manifestJson = JSONObject(manifestText)
            val digestMeta = manifestJson.optJSONObject("intelDigest")
                ?: error("intelDigest entry missing in kb_manifest.json")

            val path = digestMeta.getString("path")
            val expectedSha = digestMeta.getString("sha256")
            val digestBytes = fetchBytes("$baseUrl/$path?t=$nonce")

            val actualSha = MessageDigest.getInstance("SHA-256")
                .digest(digestBytes)
                .joinToString("") { "%02x".format(it) }

            check(actualSha.equals(expectedSha, ignoreCase = true)) {
                "SHA-256 mismatch on intel_digest.json"
            }

            parseDigest(digestBytes.decodeToString())
        }
    }

    private fun fetchBytes(urlStr: String): ByteArray {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 20_000
            useCaches = false
            setRequestProperty("Cache-Control", "no-cache, no-store")
            setRequestProperty("User-Agent", "SecPulse-Android/2.0")
        }
        return conn.inputStream.use { it.readBytes() }
    }

    private fun parseDigest(raw: String): IntelDigest {
        val root = JSONObject(raw)
        val stats = root.optJSONObject("stats") ?: JSONObject()
        val arr = root.optJSONArray("clusters") ?: JSONArray()
        val clusters = buildList {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                add(
                    IntelCluster(
                        clusterKey = o.getString("clusterKey"),
                        primaryCve = o.optString("primaryCve").takeIf { it.isNotEmpty() && it != "null" },
                        relatedCves = o.optJSONArray("relatedCves").toStringList(),
                        headline = o.getString("headline"),
                        summary = o.optString("summary"),
                        links = o.optJSONArray("links").toStringList(),
                        sources = o.optJSONArray("sources").toStringList(),
                        matchedTags = o.optJSONArray("matchedTags").toStringList(),
                        isStackRelevant = o.optBoolean("isStackRelevant", false),
                        priorityScore = o.optInt("priorityScore", 0),
                        reasonBadges = o.optJSONArray("reasonBadges").toStringList(),
                        inKev = o.optBoolean("inKev", false),
                        kevDueDate = o.optString("kevDueDate").takeIf { it.isNotEmpty() && it != "null" },
                        forensicTriage = o.optBoolean("forensicTriage", false),
                        cwes = o.optJSONArray("cwes").toStringList(),
                        epssScore = o.optDouble("epssScore", 0.0),
                        epssDelta = o.optDouble("epssDelta", 0.0),
                        deltaFingerprint = o.optString("deltaFingerprint", ""),
                        updatedAt = o.optString("updatedAt", "")
                    )
                )
            }
        }

        val iocArr = root.optJSONArray("recentIocs") ?: JSONArray()
        val iocs = buildList {
            for (i in 0 until iocArr.length()) {
                val o = iocArr.getJSONObject(i)
                add(
                    ThreatIoc(
                        ioc = o.optString("ioc"),
                        type = o.optString("type"),
                        malware = o.optString("malware"),
                        confidence = o.optInt("confidence", 0),
                        firstSeen = o.optString("first_seen")
                    )
                )
            }
        }

        return IntelDigest(
            generatedAt = root.optString("generatedAt", "Unknown"),
            totalClusters = stats.optInt("totalClusters", clusters.size),
            stackRelevantCount = stats.optInt("stackRelevantCount", clusters.count { it.isStackRelevant }),
            filteredNoiseCount = stats.optInt("filteredNoiseCount", clusters.count { !it.isStackRelevant }),
            clusters = clusters,
            recentIocs = iocs
        )
    }

    private fun JSONArray?.toStringList(): List<String> {
        if (this == null) return emptyList()
        return buildList {
            for (i in 0 until length()) add(optString(i))
        }
    }
}

class CriticalWatchCoordinator(
    private val poller: GitIntelPoller,
    private val triageStore: TriageStateStore,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
) {
    private val _cadence = MutableStateFlow(SyncCadence.NORMAL_60M)
    val cadence: StateFlow<SyncCadence> = _cadence.asStateFlow()

    private val _isSyncing = MutableStateFlow(false)
    val isSyncing: StateFlow<Boolean> = _isSyncing.asStateFlow()

    private val _digest = MutableStateFlow<IntelDigest?>(null)
    val digest: StateFlow<IntelDigest?> = _digest.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    private var timerJob: Job? = null

    fun setCadence(newCadence: SyncCadence) {
        _cadence.value = newCadence
        timerJob?.cancel()
        if (newCadence.intervalMs > 0L) {
            timerJob = scope.launch {
                while (isActive) {
                    pollNow()
                    delay(newCadence.intervalMs)
                }
            }
        }
    }

    fun pollNow() {
        if (_isSyncing.value) return
        scope.launch {
            _isSyncing.value = true
            _lastError.value = null
            poller.pollGitNow()
                .onSuccess { raw ->
                    val hydrated = raw.clusters.map { triageStore.applyState(it) }
                    _digest.value = raw.copy(clusters = hydrated)
                }
                .onFailure { err ->
                    _lastError.value = err.message ?: "Git poll failed"
                }
            _isSyncing.value = false
        }
    }

    fun updateTriage(cluster: IntelCluster, status: TriageStatus) {
        triageStore.setStatus(cluster.clusterKey, status, cluster.deltaFingerprint)
        val current = _digest.value ?: return
        val updatedList = current.clusters.map {
            if (it.clusterKey == cluster.clusterKey) it.copy(triageStatus = status, isDeltaEscalated = false) else it
        }
        _digest.value = current.copy(clusters = updatedList)
    }

    fun lookupArtifact(query: String): List<IntelCluster> {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return emptyList()
        return _digest.value?.clusters.orEmpty().filter { c ->
            c.clusterKey.lowercase().contains(q) ||
                c.relatedCves.any { it.lowercase().contains(q) } ||
                c.cwes.any { it.lowercase().contains(q) } ||
                c.headline.lowercase().contains(q) ||
                c.summary.lowercase().contains(q)
        }
    }
}

object MorningBriefGenerator {
    fun build(digest: IntelDigest, dueHorizonIso: String = LocalDate.now().plusDays(3).toString()): MorningBriefSummary {
        val activeStack = digest.clusters.filter {
            it.isStackRelevant && it.triageStatus in setOf(TriageStatus.NEW, TriageStatus.TRACKING)
        }
        return MorningBriefSummary(
            emergencyStackHits = activeStack.filter {
                it.forensicTriage || it.priorityScore >= 70 || it.reasonBadges.any { b -> b.contains("OOB") }
            }.take(5),
            kevDueSoon = activeStack.filter {
                it.inKev && it.kevDueDate != null && it.kevDueDate <= dueHorizonIso
            }.take(5),
            epssSpikes = activeStack.filter { it.epssDelta >= 0.15 }.take(4),
            totalReviewed = digest.totalClusters,
            outsideStackMuted = digest.filteredNoiseCount,
            patchedMuted = digest.clusters.count { it.triageStatus == TriageStatus.PATCHED }
        )
    }
}
