package com.grandpagimli.secpulse.intel

import android.content.Context
import com.grandpagimli.secpulse.data.db.DigestIocEntity
import com.grandpagimli.secpulse.data.db.IntelClusterEntity
import com.grandpagimli.secpulse.data.db.SecPulseDatabase
import com.grandpagimli.secpulse.data.db.TriageStateEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.time.LocalDate
import java.util.concurrent.ConcurrentHashMap

enum class SyncCadence(val label: String, val intervalMs: Long) {
    CRITICAL_15M("15m Critical Watch", 15L * 60_000L),
    NORMAL_60M("60m Standard", 60L * 60_000L),
    MANUAL_ONLY("Manual Git Poll", 0L),
}

enum class TriageStatus(val displayLabel: String) {
    NEW("New"),
    INVESTIGATING("Investigating"),
    TRACKING("Tracking"),
    MITIGATED("Mitigated"),
    PATCHED("Patched"),
    NOT_APPLICABLE("N/A"),
    ;

    fun isActive(): Boolean = this == NEW || this == INVESTIGATING || this == TRACKING
    fun isQuietTerminal(): Boolean = this == MITIGATED || this == PATCHED || this == NOT_APPLICABLE
}

data class SsvcInfo(
    val exploitation: String = "unknown",
    val automatable: String = "unknown",
    val technicalImpact: String = "unknown",
) {
    val isActive: Boolean get() = exploitation.equals("active", ignoreCase = true)
    val isAutoTotal: Boolean
        get() = automatable.equals("yes", ignoreCase = true) &&
            technicalImpact.equals("total", ignoreCase = true)
}

data class DetectionRule(
    val title: String,
    val id: String = "",
    val source: String = "SigmaHQ",
    val path: String = "",
    val rawYaml: String = "",
    val queries: Map<String, String> = emptyMap(),
)

data class BodChecklistStep(
    val step: Int,
    val phase: String,
    val window: String,
    val action: String,
)

data class SourceStatusEntry(
    val name: String,
    val status: String,
    val count: Int = 0,
    val detail: String = "",
)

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
    val isDeltaEscalated: Boolean = false,
    // v3 additive fields (defaults keep existing callers compatible)
    val priorityTier: String = "READING_BRIEF",
    val alertLane: String = "READING",
    val inCisaKev: Boolean = inKev,
    val inEuvdKev: Boolean = false,
    val inVulncheckKev: Boolean = false,
    val kevDateAdded: String? = null,
    val kevRequiredAction: String = "",
    val knownRansomware: String = "Unknown",
    val ssvc: SsvcInfo = SsvcInfo(),
    val hasPublicPoc: Boolean = false,
    val epssBucket: String = "none",
    val reopenReasons: List<String> = emptyList(),
    val iaLinks: List<String> = emptyList(),
    val detectionRules: List<DetectionRule> = emptyList(),
    val bod2604Checklist: List<BodChecklistStep> = emptyList(),
    val advisoryRevision: String = "",
    val publishedAt: String? = null,
    val hasTextUpdate: Boolean = false,
    val analystNotes: String = "",
)

data class ThreatIoc(
    val ioc: String,
    val type: String,
    val malware: String,
    val confidence: Int,
    val firstSeen: String,
    val defanged: String = ioc,
    val source: String = "ThreatFox",
    val vtUrl: String = "",
    val greynoiseUrl: String = "",
    val shodanUrl: String = "",
)

data class IntelDigest(
    val generatedAt: String,
    val totalClusters: Int,
    val stackRelevantCount: Int,
    val filteredNoiseCount: Int,
    val clusters: List<IntelCluster>,
    val recentIocs: List<ThreatIoc>,
    val digestFormat: String = "v2",
    val kevCount: Int = 0,
    val forensicTriageCount: Int = 0,
    val flashAlertCount: Int = 0,
    val sigmaMatchedCount: Int = 0,
    val signatureVerified: Boolean = false,
    val sourcesStatus: List<SourceStatusEntry> = emptyList(),
)

data class MorningBriefSummary(
    val emergencyStackHits: List<IntelCluster>,
    val kevDueSoon: List<IntelCluster>,
    val epssSpikes: List<IntelCluster>,
    val totalReviewed: Int,
    val outsideStackMuted: Int,
    val patchedMuted: Int,
    val quietMuted: Int = patchedMuted,
)

class TriageStateStore(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences("secpulse_triage_state_v2", Context.MODE_PRIVATE)
    private val dao by lazy { SecPulseDatabase.get(appContext).dao() }
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val cache = ConcurrentHashMap<String, TriageStateEntity>()
    @Volatile private var dbHydrated = false

    suspend fun ensureHydrated() = withContext(Dispatchers.IO) {
        if (dbHydrated) return@withContext
        val rows = dao.allTriageStates()
        rows.forEach { cache[it.clusterKey] = it }

        // One-time import from legacy SharedPreferences store
        val migratedKey = "__migrated_v2_to_room__"
        if (!prefs.getBoolean(migratedKey, false)) {
            val now = System.currentTimeMillis()
            prefs.all.forEach { (key, value) ->
                if (key == migratedKey || value !is String || cache.containsKey(key)) return@forEach
                val parts = value.split("|", limit = 2)
                val status = runCatching { TriageStatus.valueOf(parts[0]) }.getOrDefault(TriageStatus.NEW)
                val entity = TriageStateEntity(
                    clusterKey = key,
                    status = status.name,
                    savedFingerprint = parts.getOrNull(1).orEmpty(),
                    savedAdvisoryRevision = "",
                    isDeltaEscalated = false,
                    hasTextUpdate = false,
                    analystNotes = "",
                    updatedAtMs = now,
                )
                cache[key] = entity
                dao.upsertTriageState(entity)
            }
            prefs.edit().putBoolean(migratedKey, true).apply()
        }
        dbHydrated = true
    }

    fun applyState(cluster: IntelCluster): IntelCluster {
        val saved = cache[cluster.clusterKey] ?: legacyEntry(cluster.clusterKey) ?: return cluster
        val savedStatus = runCatching { TriageStatus.valueOf(saved.status) }.getOrDefault(TriageStatus.NEW)

        val materialChanged = saved.savedFingerprint.isNotEmpty() &&
            saved.savedFingerprint != cluster.deltaFingerprint
        val textChanged = saved.savedAdvisoryRevision.isNotEmpty() &&
            cluster.advisoryRevision.isNotEmpty() &&
            saved.savedAdvisoryRevision != cluster.advisoryRevision

        return if (savedStatus.isQuietTerminal() && materialChanged) {
            val reopened = saved.copy(
                status = TriageStatus.NEW.name,
                savedFingerprint = cluster.deltaFingerprint,
                savedAdvisoryRevision = cluster.advisoryRevision,
                isDeltaEscalated = true,
                hasTextUpdate = textChanged,
                updatedAtMs = System.currentTimeMillis(),
            )
            putAndPersist(reopened)
            cluster.copy(
                triageStatus = TriageStatus.NEW,
                isDeltaEscalated = true,
                hasTextUpdate = textChanged,
                analystNotes = saved.analystNotes,
                reasonBadges = listOf("Delta Escalation") + cluster.reasonBadges.filterNot { it == "Delta Escalation" },
            )
        } else {
            val updatedRev = if (textChanged && !saved.hasTextUpdate) {
                saved.copy(hasTextUpdate = true).also(::putAndPersist)
            } else {
                saved
            }
            cluster.copy(
                triageStatus = savedStatus,
                isDeltaEscalated = updatedRev.isDeltaEscalated,
                hasTextUpdate = updatedRev.hasTextUpdate,
                analystNotes = updatedRev.analystNotes,
            )
        }
    }

    fun setStatus(
        clusterKey: String,
        status: TriageStatus,
        deltaFingerprint: String,
        advisoryRevision: String = "",
        analystNotes: String? = null,
    ) {
        val existing = cache[clusterKey]
        val entity = TriageStateEntity(
            clusterKey = clusterKey,
            status = status.name,
            savedFingerprint = deltaFingerprint,
            savedAdvisoryRevision = advisoryRevision.ifEmpty { existing?.savedAdvisoryRevision.orEmpty() },
            isDeltaEscalated = false,
            hasTextUpdate = false,
            analystNotes = analystNotes ?: existing?.analystNotes.orEmpty(),
            updatedAtMs = System.currentTimeMillis(),
        )
        putAndPersist(entity)
    }

    fun setNotes(clusterKey: String, notes: String, deltaFingerprint: String, advisoryRevision: String = "") {
        val existing = cache[clusterKey]
        val entity = TriageStateEntity(
            clusterKey = clusterKey,
            status = existing?.status ?: TriageStatus.NEW.name,
            savedFingerprint = existing?.savedFingerprint?.ifEmpty { deltaFingerprint } ?: deltaFingerprint,
            savedAdvisoryRevision = existing?.savedAdvisoryRevision?.ifEmpty { advisoryRevision } ?: advisoryRevision,
            isDeltaEscalated = existing?.isDeltaEscalated ?: false,
            hasTextUpdate = existing?.hasTextUpdate ?: false,
            analystNotes = notes,
            updatedAtMs = System.currentTimeMillis(),
        )
        putAndPersist(entity)
    }

    private fun putAndPersist(entity: TriageStateEntity) {
        cache[entity.clusterKey] = entity
        prefs.edit().putString(entity.clusterKey, "${entity.status}|${entity.savedFingerprint}").apply()
        ioScope.launch { dao.upsertTriageState(entity) }
    }

    private fun legacyEntry(clusterKey: String): TriageStateEntity? {
        val raw = prefs.getString(clusterKey, null) ?: return null
        val parts = raw.split("|", limit = 2)
        val status = runCatching { TriageStatus.valueOf(parts[0]) }.getOrDefault(TriageStatus.NEW)
        return TriageStateEntity(
            clusterKey = clusterKey,
            status = status.name,
            savedFingerprint = parts.getOrNull(1).orEmpty(),
            savedAdvisoryRevision = "",
            isDeltaEscalated = false,
            hasTextUpdate = false,
            analystNotes = "",
            updatedAtMs = 0L,
        ).also { cache[clusterKey] = it }
    }
}

class GitIntelPoller(
    private val repoOwner: String = "GrandpaGimli",
    private val repoName: String = "secpulse-intel",
    private val branch: String = "main",
    private val publicKeyB64: String = Ed25519Verifier.DIGEST_PUBKEY_B64,
    private val requireSignature: Boolean = true,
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
            val sigPath = digestMeta.optString("sigPath").takeIf { it.isNotEmpty() && it != "null" }
            val digestBytes = fetchBytes("$baseUrl/$path?t=$nonce")

            val actualSha = MessageDigest.getInstance("SHA-256")
                .digest(digestBytes)
                .joinToString("") { "%02x".format(it) }

            check(actualSha.equals(expectedSha, ignoreCase = true)) {
                "SHA-256 mismatch on intel_digest.json"
            }

            var sigVerified = false
            if (sigPath != null) {
                val sigB64 = fetchBytes("$baseUrl/$sigPath?t=$nonce").decodeToString().trim()
                sigVerified = Ed25519Verifier.verifyBase64(digestBytes, sigB64, publicKeyB64)
                check(sigVerified) { "Ed25519 signature verification failed for intel_digest.json" }
            } else if (requireSignature) {
                error("Missing Ed25519 signature path in kb_manifest.json")
            }

            parseDigest(digestBytes.decodeToString(), sigVerified)
        }
    }

    private fun fetchBytes(urlStr: String): ByteArray {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 20_000
            useCaches = false
            setRequestProperty("Cache-Control", "no-cache, no-store")
            setRequestProperty("User-Agent", "SecPulse-Android/3.0")
        }
        val code = conn.responseCode
        check(code in 200..299) { "HTTP $code fetching ${urlStr.substringBefore('?')}" }
        return conn.inputStream.use { it.readBytes() }
    }

    private fun parseDigest(raw: String, signatureVerified: Boolean): IntelDigest {
        val root = JSONObject(raw)
        val stats = root.optJSONObject("stats") ?: JSONObject()
        val arr = root.optJSONArray("clusters") ?: JSONArray()
        val clusters = buildList {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                val ssvcObj = o.optJSONObject("ssvc")
                val inCisa = o.optBoolean("inCisaKev", o.optBoolean("inKev", false))
                add(
                    IntelCluster(
                        clusterKey = o.getString("clusterKey"),
                        primaryCve = o.optNullableString("primaryCve"),
                        relatedCves = o.optJSONArray("relatedCves").toStringList(),
                        headline = o.getString("headline"),
                        summary = o.optString("summary"),
                        links = o.optJSONArray("links").toStringList(),
                        sources = o.optJSONArray("sources").toStringList(),
                        matchedTags = o.optJSONArray("matchedTags").toStringList(),
                        isStackRelevant = o.optBoolean("isStackRelevant", false),
                        priorityScore = o.optInt("priorityScore", 0),
                        reasonBadges = o.optJSONArray("reasonBadges").toStringList(),
                        inKev = o.optBoolean("inKev", inCisa),
                        kevDueDate = o.optNullableString("kevDueDate"),
                        forensicTriage = o.optBoolean("forensicTriage", false),
                        cwes = o.optJSONArray("cwes").toStringList(),
                        epssScore = o.optDouble("epssScore", 0.0),
                        epssDelta = o.optDouble("epssDelta", 0.0),
                        deltaFingerprint = o.optString("deltaFingerprint", ""),
                        updatedAt = o.optString("updatedAt", ""),
                        priorityTier = o.optString("priorityTier", "READING_BRIEF"),
                        alertLane = o.optString("alertLane", if (o.optBoolean("isStackRelevant")) "STACK" else "READING"),
                        inCisaKev = inCisa,
                        inEuvdKev = o.optBoolean("inEuvdKev", false),
                        inVulncheckKev = o.optBoolean("inVulncheckKev", false),
                        kevDateAdded = o.optNullableString("kevDateAdded"),
                        kevRequiredAction = o.optString("kevRequiredAction", ""),
                        knownRansomware = o.optString("knownRansomware", "Unknown"),
                        ssvc = SsvcInfo(
                            exploitation = ssvcObj?.optString("exploitation", "unknown") ?: "unknown",
                            automatable = ssvcObj?.optString("automatable", "unknown") ?: "unknown",
                            technicalImpact = ssvcObj?.optString("technicalImpact", "unknown") ?: "unknown",
                        ),
                        hasPublicPoc = o.optBoolean("hasPublicPoc", false),
                        epssBucket = o.optString("epssBucket", "none"),
                        reopenReasons = o.optJSONArray("reopenReasons").toStringList(),
                        iaLinks = o.optJSONArray("iaLinks").toStringList(),
                        detectionRules = parseDetectionRules(o.optJSONArray("detectionRules")),
                        bod2604Checklist = parseChecklist(o.optJSONArray("bod2604Checklist")),
                        advisoryRevision = o.optString("advisoryRevision", ""),
                        publishedAt = o.optNullableString("publishedAt"),
                    ),
                )
            }
        }

        val iocArr = root.optJSONArray("recentIocs") ?: JSONArray()
        val iocs = buildList {
            for (i in 0 until iocArr.length()) {
                val o = iocArr.getJSONObject(i)
                val valStr = o.optString("ioc")
                add(
                    ThreatIoc(
                        ioc = valStr,
                        type = o.optString("type"),
                        malware = o.optString("malware"),
                        confidence = o.optInt("confidence", 0),
                        firstSeen = o.optString("first_seen"),
                        defanged = o.optString("defanged", valStr),
                        source = o.optString("source", "ThreatFox"),
                        vtUrl = o.optString("vtUrl", ""),
                        greynoiseUrl = o.optString("greynoiseUrl", ""),
                        shodanUrl = o.optString("shodanUrl", ""),
                    ),
                )
            }
        }

        val statusObj = root.optJSONObject("sourcesStatus")
        val statusList = buildList {
            if (statusObj != null) {
                val keys = statusObj.keys()
                while (keys.hasNext()) {
                    val name = keys.next()
                    val v = statusObj.optJSONObject(name) ?: continue
                    add(
                        SourceStatusEntry(
                            name = name,
                            status = v.optString("status", "unknown"),
                            count = v.optInt("count", v.optInt("indexedCves", v.optInt("cachedCount", 0))),
                            detail = v.optString("detail", ""),
                        ),
                    )
                }
            }
        }

        return IntelDigest(
            generatedAt = root.optString("generatedAt", "Unknown"),
            totalClusters = stats.optInt("totalClusters", clusters.size),
            stackRelevantCount = stats.optInt("stackRelevantCount", clusters.count { it.isStackRelevant }),
            filteredNoiseCount = stats.optInt("filteredNoiseCount", clusters.count { !it.isStackRelevant }),
            clusters = clusters,
            recentIocs = iocs,
            digestFormat = root.optString("digestFormat", "v2"),
            kevCount = stats.optInt("kevCount", clusters.count { it.inCisaKev }),
            forensicTriageCount = stats.optInt("forensicTriageCount", clusters.count { it.forensicTriage }),
            flashAlertCount = stats.optInt("flashAlertCount", clusters.count { it.alertLane == "FLASH" }),
            sigmaMatchedCount = stats.optInt("sigmaMatchedCount", clusters.count { it.detectionRules.isNotEmpty() }),
            signatureVerified = signatureVerified,
            sourcesStatus = statusList,
        )
    }
}

class CriticalWatchCoordinator(
    private val poller: GitIntelPoller,
    private val triageStore: TriageStateStore,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate),
    private val database: SecPulseDatabase? = null,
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

    init {
        scope.launch {
            triageStore.ensureHydrated()
            database?.let { loadCachedFromDb(it) }
        }
    }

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
            triageStore.ensureHydrated()
            poller.pollGitNow()
                .onSuccess { raw ->
                    val hydrated = raw.clusters.map { triageStore.applyState(it) }
                    _digest.value = raw.copy(clusters = hydrated)
                    database?.let { db ->
                        withContext(Dispatchers.IO) {
                            db.dao().replaceDigestSnapshot(
                                clusters = raw.clusters.map { it.toEntity() },
                                iocs = raw.recentIocs.map { it.toEntity() },
                            )
                        }
                    }
                }
                .onFailure { err ->
                    _lastError.value = err.message ?: "Git poll failed"
                }
            _isSyncing.value = false
        }
    }

    fun updateTriage(cluster: IntelCluster, status: TriageStatus) {
        triageStore.setStatus(cluster.clusterKey, status, cluster.deltaFingerprint, cluster.advisoryRevision)
        val current = _digest.value ?: return
        val updatedList = current.clusters.map {
            if (it.clusterKey == cluster.clusterKey) {
                it.copy(triageStatus = status, isDeltaEscalated = false, hasTextUpdate = false)
            } else {
                it
            }
        }
        _digest.value = current.copy(clusters = updatedList)
    }

    fun updateNotes(cluster: IntelCluster, notes: String) {
        triageStore.setNotes(cluster.clusterKey, notes, cluster.deltaFingerprint, cluster.advisoryRevision)
        val current = _digest.value ?: return
        val updatedList = current.clusters.map {
            if (it.clusterKey == cluster.clusterKey) it.copy(analystNotes = notes) else it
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
                c.summary.lowercase().contains(q) ||
                c.analystNotes.lowercase().contains(q)
        }
    }

    private suspend fun loadCachedFromDb(db: SecPulseDatabase) {
        if (_digest.value != null) return
        val cachedClusters = withContext(Dispatchers.IO) { db.dao().allDigestClusters() }
        if (cachedClusters.isEmpty()) return
        val cachedIocs = withContext(Dispatchers.IO) { db.dao().allDigestIocs() }
        val hydrated = cachedClusters.map { triageStore.applyState(it.toDomain()) }
        _digest.value = IntelDigest(
            generatedAt = cachedClusters.maxOfOrNull { it.updatedAt } ?: "Cached",
            totalClusters = hydrated.size,
            stackRelevantCount = hydrated.count { it.isStackRelevant },
            filteredNoiseCount = hydrated.count { !it.isStackRelevant },
            clusters = hydrated,
            recentIocs = cachedIocs.map { it.toDomain() },
            digestFormat = "v3-cached",
            kevCount = hydrated.count { it.inCisaKev },
            forensicTriageCount = hydrated.count { it.forensicTriage },
            flashAlertCount = hydrated.count { it.alertLane == "FLASH" },
            sigmaMatchedCount = hydrated.count { it.detectionRules.isNotEmpty() },
            signatureVerified = true,
        )
    }
}

object MorningBriefGenerator {
    fun build(
        digest: IntelDigest,
        dueHorizonIso: String = LocalDate.now().plusDays(3).toString(),
    ): MorningBriefSummary {
        val activeStack = digest.clusters.filter {
            it.isStackRelevant && it.triageStatus.isActive()
        }
        return MorningBriefSummary(
            emergencyStackHits = activeStack.filter {
                it.forensicTriage ||
                    it.alertLane == "FLASH" ||
                    it.priorityScore >= 70 ||
                    it.reasonBadges.any { b -> b.contains("OOB") }
            }.take(5),
            kevDueSoon = activeStack.filter {
                it.inKev && it.kevDueDate != null && it.kevDueDate <= dueHorizonIso
            }.take(5),
            epssSpikes = activeStack.filter { it.epssDelta >= 0.15 }.take(4),
            totalReviewed = digest.totalClusters,
            outsideStackMuted = digest.filteredNoiseCount,
            patchedMuted = digest.clusters.count { it.triageStatus == TriageStatus.PATCHED },
            quietMuted = digest.clusters.count { it.triageStatus.isQuietTerminal() },
        )
    }
}

private fun JSONObject.optNullableString(key: String): String? =
    optString(key).takeIf { it.isNotEmpty() && it != "null" }

private fun JSONArray?.toStringList(): List<String> {
    if (this == null) return emptyList()
    return buildList { for (i in 0 until length()) add(optString(i)) }
}

private fun List<String>.toJsonString(): String = JSONArray(this).toString()

private fun parseDetectionRules(arr: JSONArray?): List<DetectionRule> {
    if (arr == null) return emptyList()
    return buildList {
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val qObj = o.optJSONObject("queries")
            val qMap = mutableMapOf<String, String>()
            if (qObj != null) {
                val keys = qObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = qObj.optString(k)
                    if (v.isNotEmpty()) qMap[k] = v
                }
            }
            add(
                DetectionRule(
                    title = o.optString("title", "Sigma Rule"),
                    id = o.optString("id", ""),
                    source = o.optString("source", "SigmaHQ"),
                    path = o.optString("path", ""),
                    rawYaml = o.optString("rawYaml", ""),
                    queries = qMap,
                ),
            )
        }
    }
}

private fun List<DetectionRule>.rulesToJsonString(): String {
    val arr = JSONArray()
    forEach { r ->
        arr.put(
            JSONObject().apply {
                put("title", r.title)
                put("id", r.id)
                put("source", r.source)
                put("path", r.path)
                put("rawYaml", r.rawYaml)
                put("queries", JSONObject(r.queries))
            },
        )
    }
    return arr.toString()
}

private fun parseChecklist(arr: JSONArray?): List<BodChecklistStep> {
    if (arr == null) return emptyList()
    return buildList {
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            add(
                BodChecklistStep(
                    step = o.optInt("step", i + 1),
                    phase = o.optString("phase", ""),
                    window = o.optString("window", ""),
                    action = o.optString("action", ""),
                ),
            )
        }
    }
}

private fun List<BodChecklistStep>.stepsToJsonString(): String {
    val arr = JSONArray()
    forEach { s ->
        arr.put(
            JSONObject().apply {
                put("step", s.step)
                put("phase", s.phase)
                put("window", s.window)
                put("action", s.action)
            },
        )
    }
    return arr.toString()
}

internal fun IntelCluster.toEntity() = IntelClusterEntity(
    clusterKey = clusterKey,
    primaryCve = primaryCve,
    relatedCvesJson = relatedCves.toJsonString(),
    headline = headline,
    summary = summary,
    linksJson = links.toJsonString(),
    sourcesJson = sources.toJsonString(),
    matchedTagsJson = matchedTags.toJsonString(),
    isStackRelevant = isStackRelevant,
    priorityScore = priorityScore,
    priorityTier = priorityTier,
    alertLane = alertLane,
    reasonBadgesJson = reasonBadges.toJsonString(),
    inCisaKev = inCisaKev,
    inEuvdKev = inEuvdKev,
    inVulncheckKev = inVulncheckKev,
    kevDueDate = kevDueDate,
    kevDateAdded = kevDateAdded,
    kevRequiredAction = kevRequiredAction,
    knownRansomware = knownRansomware,
    forensicTriage = forensicTriage,
    cwesJson = cwes.toJsonString(),
    ssvcExploitation = ssvc.exploitation,
    ssvcAutomatable = ssvc.automatable,
    ssvcTechnicalImpact = ssvc.technicalImpact,
    hasPublicPoc = hasPublicPoc,
    epssScore = epssScore,
    epssDelta = epssDelta,
    epssBucket = epssBucket,
    reopenReasonsJson = reopenReasons.toJsonString(),
    iaLinksJson = iaLinks.toJsonString(),
    detectionRulesJson = detectionRules.rulesToJsonString(),
    bod2604ChecklistJson = bod2604Checklist.stepsToJsonString(),
    deltaFingerprint = deltaFingerprint,
    advisoryRevision = advisoryRevision,
    publishedAt = publishedAt,
    updatedAt = updatedAt,
)

private fun IntelClusterEntity.toDomain() = IntelCluster(
    clusterKey = clusterKey,
    primaryCve = primaryCve,
    relatedCves = JSONArray(relatedCvesJson).toStringList(),
    headline = headline,
    summary = summary,
    links = JSONArray(linksJson).toStringList(),
    sources = JSONArray(sourcesJson).toStringList(),
    matchedTags = JSONArray(matchedTagsJson).toStringList(),
    isStackRelevant = isStackRelevant,
    priorityScore = priorityScore,
    reasonBadges = JSONArray(reasonBadgesJson).toStringList(),
    inKev = inCisaKev,
    kevDueDate = kevDueDate,
    forensicTriage = forensicTriage,
    cwes = JSONArray(cwesJson).toStringList(),
    epssScore = epssScore,
    epssDelta = epssDelta,
    deltaFingerprint = deltaFingerprint,
    updatedAt = updatedAt,
    priorityTier = priorityTier,
    alertLane = alertLane,
    inCisaKev = inCisaKev,
    inEuvdKev = inEuvdKev,
    inVulncheckKev = inVulncheckKev,
    kevDateAdded = kevDateAdded,
    kevRequiredAction = kevRequiredAction,
    knownRansomware = knownRansomware,
    ssvc = SsvcInfo(ssvcExploitation, ssvcAutomatable, ssvcTechnicalImpact),
    hasPublicPoc = hasPublicPoc,
    epssBucket = epssBucket,
    reopenReasons = JSONArray(reopenReasonsJson).toStringList(),
    iaLinks = JSONArray(iaLinksJson).toStringList(),
    detectionRules = parseDetectionRules(JSONArray(detectionRulesJson)),
    bod2604Checklist = parseChecklist(JSONArray(bod2604ChecklistJson)),
    advisoryRevision = advisoryRevision,
    publishedAt = publishedAt,
)

internal fun ThreatIoc.toEntity(): DigestIocEntity {
    val key = MessageDigest.getInstance("SHA-256")
        .digest("$source|$ioc".toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
        .take(24)
    return DigestIocEntity(
        iocKey = key,
        ioc = ioc,
        defanged = defanged,
        type = type,
        malware = malware,
        confidence = confidence,
        firstSeen = firstSeen,
        source = source,
        vtUrl = vtUrl,
        greynoiseUrl = greynoiseUrl,
        shodanUrl = shodanUrl,
    )
}

private fun DigestIocEntity.toDomain() = ThreatIoc(
    ioc = ioc,
    type = type,
    malware = malware,
    confidence = confidence,
    firstSeen = firstSeen,
    defanged = defanged,
    source = source,
    vtUrl = vtUrl,
    greynoiseUrl = greynoiseUrl,
    shodanUrl = shodanUrl,
)
