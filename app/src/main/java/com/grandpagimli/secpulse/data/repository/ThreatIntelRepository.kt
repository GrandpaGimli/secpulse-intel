package com.grandpagimli.secpulse.data.repository

import android.content.Context
import com.grandpagimli.secpulse.data.AppPrefs
import com.grandpagimli.secpulse.data.db.ArticleEntity
import com.grandpagimli.secpulse.data.db.EdrQueryEntity
import com.grandpagimli.secpulse.data.db.FullPlaybook
import com.grandpagimli.secpulse.data.db.IocBaselineEntity
import com.grandpagimli.secpulse.data.db.KevEntity
import com.grandpagimli.secpulse.data.db.PlaybookEntity
import com.grandpagimli.secpulse.data.db.SecPulseDatabase
import com.grandpagimli.secpulse.data.db.TriggerEntity
import com.grandpagimli.secpulse.data.remote.ExploitRadarClient
import com.grandpagimli.secpulse.data.remote.KbOtaSyncClient
import com.grandpagimli.secpulse.data.remote.RawItem
import com.grandpagimli.secpulse.data.remote.RssPullParser
import com.grandpagimli.secpulse.data.remote.fetchText
import com.grandpagimli.secpulse.domain.ExploitMaturity
import com.grandpagimli.secpulse.domain.IntelAnalyzer
import com.grandpagimli.secpulse.domain.KbBundle
import com.grandpagimli.secpulse.domain.KbCodec
import com.grandpagimli.secpulse.domain.KnowledgebaseResolver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import java.util.concurrent.TimeUnit

data class SyncResult(val newArticles: List<ArticleEntity>, val errors: List<String>)

class ThreatIntelRepository(context: Context) {
    private val appContext = context.applicationContext
    private val dao = SecPulseDatabase.get(appContext).dao()
    val prefs = AppPrefs(appContext)

    private val http = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(45, TimeUnit.SECONDS)
        .build()
    private val radar = ExploitRadarClient(http)
    private val rss = RssPullParser()
    private val ota = KbOtaSyncClient(http)

    val articles: Flow<List<ArticleEntity>> = dao.observeArticles()
    val playbooks: Flow<List<FullPlaybook>> = dao.observeFullPlaybooks()

    fun observeArticle(id: String): Flow<ArticleEntity?> = dao.observeArticle(id)
    fun observeKev(cves: List<String>): Flow<List<KevEntity>> = dao.observeKevForCves(cves)
    fun observePlaybooks(ids: List<String>): Flow<List<FullPlaybook>> = dao.observeFullPlaybooksByIds(ids)

    // ---------------------------------------------------------------- KB seeding / OTA

    suspend fun seedKbIfNeeded() = withContext(Dispatchers.IO) {
        val text = appContext.assets.open(SEED_ASSET).bufferedReader().use { it.readText() }
        val bundle = KbCodec.parse(text)
        if (dao.playbookCount() == 0 || bundle.version > prefs.kbVersion) {
            importBundle(bundle)
        }
    }

    suspend fun importBundle(bundle: KbBundle) {
        for (p in bundle.playbooks) {
            dao.upsertPlaybookBundle(
                playbook = PlaybookEntity(
                    id = p.id, title = p.title, description = p.description, category = p.category,
                    mitigation = p.mitigation, remediation = p.remediation.joinToString("\n"),
                    powershell = p.powershell,
                ),
                queries = p.queries.map { EdrQueryEntity(playbookId = p.id, platform = it.platform, title = it.title, query = it.query, fpNotes = it.fpNotes) },
                iocs = p.iocs.map { IocBaselineEntity(playbookId = p.id, type = it.type, value = it.value) },
                triggers = p.triggers.map { TriggerEntity(playbookId = p.id, triggerType = it.type, triggerValue = it.value) },
            )
        }
        prefs.kbVersion = maxOf(prefs.kbVersion, bundle.version)
    }

    /** Returns a human-readable status line. */
    suspend fun syncKbOta(): String = withContext(Dispatchers.IO) {
        try {
            val bundle = ota.fetchIfNewer(prefs.otaManifestUrl, prefs.kbVersion)
            if (bundle == null) {
                "Knowledgebase is up to date (v${prefs.kbVersion})"
            } else {
                importBundle(bundle)
                "Imported ${bundle.playbooks.size} playbooks (KB v${bundle.version})"
            }
        } catch (e: Exception) {
            "KB sync failed: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    // ---------------------------------------------------------------- Feed sync

    suspend fun sync(): SyncResult = withContext(Dispatchers.IO) {
        val errors = mutableListOf<String>()
        refreshKev(errors)

        val resolver = KnowledgebaseResolver(dao.allFullPlaybooks())
        val pending = mutableListOf<RawItem>()
        for (feed in prefs.feeds) {
            try {
                val items = rss.parse(http.fetchText(feed.url), feed.name)
                val known = items.map { it.id }.chunked(400).flatMap { dao.existingIds(it) }.toSet()
                pending += items.filter { it.id !in known }
            } catch (e: Exception) {
                errors += "${feed.name}: ${e.message ?: e.javaClass.simpleName}"
            }
        }

        val analyses = pending.associateWith { IntelAnalyzer.analyze("${it.title} ${it.summary}") }
        val allCves = analyses.values.flatMap { it.cves }.distinct()
        val epss = if (allCves.isEmpty()) emptyMap() else radar.fetchEpss(allCves)
        val kev = if (allCves.isEmpty()) emptyMap() else allCves.chunked(400).flatMap { dao.kevForCves(it) }.associateBy { it.cveID }

        val now = System.currentTimeMillis()
        val fresh = analyses.map { (item, a) ->
            val text = "${item.title} ${item.summary}"
            val kevHit = a.cves.any { it in kev }
            val top = a.cves.mapNotNull { c -> epss[c]?.let { c to it } }.maxByOrNull { it.second.percentile }?.second
            val maturity = IntelAnalyzer.classify(text, kevHit, 0, top?.percentile)
            ArticleEntity(
                id = item.id,
                feedName = item.feedName,
                title = item.title,
                link = item.link,
                summary = item.summary,
                publishedAt = item.publishedAt,
                fetchedAt = now,
                cves = a.cves.joinToString(","),
                kbs = a.kbs.joinToString(","),
                mitre = a.mitre.joinToString(","),
                iocJson = KbCodec.json.encodeToString(com.grandpagimli.secpulse.domain.IocSet.serializer(), a.iocs),
                maturity = maturity.name,
                kevMatch = kevHit,
                epssScore = top?.epss,
                epssPercentile = top?.percentile,
                playbookIds = resolver.resolve(a.cves, item.title, item.summary).joinToString(",") { it.playbook.id },
            )
        }
        if (fresh.isNotEmpty()) dao.insertArticles(fresh)
        dao.pruneArticles(now - TimeUnit.DAYS.toMillis(45))
        prefs.lastSyncMs = now
        SyncResult(fresh, errors)
    }

    private suspend fun refreshKev(errors: MutableList<String>) {
        val stale = System.currentTimeMillis() - prefs.lastKevMs > TimeUnit.HOURS.toMillis(6)
        if (dao.kevCount() > 0 && !stale) return
        try {
            val entries = radar.fetchKev()
            dao.upsertKev(entries)
            prefs.lastKevMs = System.currentTimeMillis()
            reclassifyRecent()
        } catch (e: Exception) {
            errors += "CISA KEV: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    /** Re-check recent articles against the refreshed KEV catalog. */
    private suspend fun reclassifyRecent() {
        val since = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(14)
        for (a in dao.recentWithCves(since)) {
            if (a.kevMatch) continue
            if (dao.kevForCves(a.cveList()).isNotEmpty()) {
                dao.updateArticle(a.copy(kevMatch = true, maturity = ExploitMaturity.ACTIVE_EXPLOITATION.name))
            }
        }
    }

    // ---------------------------------------------------------------- On-demand enrichment

    /** GitHub PoC radar + EPSS backfill. Safe to call repeatedly; throttled per article. */
    suspend fun enrich(articleId: String) = withContext(Dispatchers.IO) {
        val a = dao.getArticle(articleId) ?: return@withContext
        val cves = a.cveList()
        if (cves.isEmpty()) return@withContext
        if (System.currentTimeMillis() - a.pocCheckedAt < TimeUnit.HOURS.toMillis(1)) return@withContext

        var count = 0
        val urls = LinkedHashSet<String>()
        var anyResult = false
        for (cve in cves.take(3)) {
            radar.fetchPocs(cve)?.let { r ->
                anyResult = true
                count += r.count
                urls += r.urls
            }
        }
        var score = a.epssScore
        var pct = a.epssPercentile
        if (pct == null) {
            val epss = radar.fetchEpss(cves)
            epss.values.maxByOrNull { it.percentile }?.let { score = it.epss; pct = it.percentile }
        }
        val kevHit = a.kevMatch || dao.kevForCves(cves).isNotEmpty()
        val maturity = IntelAnalyzer.classify("${a.title} ${a.summary}", kevHit, if (anyResult) count else a.pocCount, pct)
        dao.updateArticle(
            a.copy(
                pocCount = if (anyResult) count else a.pocCount,
                pocUrls = if (anyResult) urls.joinToString("\n") else a.pocUrls,
                pocCheckedAt = System.currentTimeMillis(),
                epssScore = score,
                epssPercentile = pct,
                kevMatch = kevHit,
                maturity = maxOf(maturity, a.maturityEnum(), compareBy<ExploitMaturity> { it.rank }).name,
            ),
        )
    }

    suspend fun markNotified(ids: List<String>) = dao.markNotified(ids)

    companion object {
        const val SEED_ASSET = "kb_seed_v1.json"
    }
}
