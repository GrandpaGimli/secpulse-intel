package com.grandpagimli.secpulse.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.grandpagimli.secpulse.data.FeedSource
import com.grandpagimli.secpulse.data.db.ArticleEntity
import com.grandpagimli.secpulse.data.db.FullPlaybook
import com.grandpagimli.secpulse.data.db.KevEntity
import com.grandpagimli.secpulse.data.repository.ThreatIntelRepository
import com.grandpagimli.secpulse.ui.feed.FeedFilter
import com.grandpagimli.secpulse.worker.SyncScheduler
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class DetailState(
    val article: ArticleEntity,
    val kev: List<KevEntity>,
    val playbooks: List<FullPlaybook>,
)

@OptIn(ExperimentalCoroutinesApi::class)
class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val repo = ThreatIntelRepository(app)

    val query = MutableStateFlow("")
    val filter = MutableStateFlow(FeedFilter.ALL)

    val articles: StateFlow<List<ArticleEntity>> =
        combine(repo.articles, query, filter) { list, q, f ->
            list.filter { f.matches(it) && (q.isBlank() || matchesQuery(it, q)) }
        }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val playbooks: StateFlow<List<FullPlaybook>> =
        repo.playbooks.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val syncing = MutableStateFlow(false)
    val status = MutableStateFlow<String?>(null)

    val feeds = MutableStateFlow(repo.prefs.feeds)
    val keywords = MutableStateFlow(repo.prefs.keywords)
    val interval = MutableStateFlow(repo.prefs.intervalMinutes)
    val otaUrl = MutableStateFlow(repo.prefs.otaManifestUrl)

    init {
        viewModelScope.launch { runCatching { repo.seedKbIfNeeded() } }
        sync()
    }

    private fun matchesQuery(a: ArticleEntity, q: String): Boolean {
        val needle = q.trim().lowercase()
        return a.title.lowercase().contains(needle) || a.summary.lowercase().contains(needle) ||
            a.cves.lowercase().contains(needle) || a.kbs.lowercase().contains(needle)
    }

    fun sync() {
        if (syncing.value) return
        viewModelScope.launch {
            syncing.value = true
            status.value = try {
                val r = repo.sync()
                val base = "${r.newArticles.size} new items"
                if (r.errors.isEmpty()) base else "$base · ${r.errors.size} feed error(s): ${r.errors.first()}"
            } catch (e: Exception) {
                "Sync failed: ${e.message ?: e.javaClass.simpleName}"
            }
            syncing.value = false
        }
    }

    fun syncKb() {
        viewModelScope.launch { status.value = repo.syncKbOta() }
    }

    fun detail(id: String): Flow<DetailState?> = repo.observeArticle(id).flatMapLatest { a ->
        if (a == null) flowOf(null)
        else {
            val ids = a.playbookIdList()
            combine(repo.observeKev(a.cveList()), repo.observePlaybooks(ids)) { kev, pbs ->
                DetailState(a, kev, pbs.sortedBy { ids.indexOf(it.playbook.id) })
            }
        }
    }

    fun enrich(id: String) {
        viewModelScope.launch { runCatching { repo.enrich(id) } }
    }

    fun clearStatus() { status.value = null }

    // ---- settings
    fun addFeed(name: String, url: String) {
        if (url.isBlank() || !url.startsWith("https://")) {
            status.value = "Feed URL must start with https://"
            return
        }
        val updated = feeds.value + FeedSource(name.ifBlank { url.substringAfter("://").substringBefore('/') }, url.trim())
        repo.prefs.feeds = updated
        feeds.value = updated
    }

    fun removeFeed(feed: FeedSource) {
        val updated = feeds.value - feed
        repo.prefs.feeds = updated
        feeds.value = repo.prefs.feeds
    }

    fun addKeyword(word: String) {
        val w = word.trim().lowercase()
        if (w.isEmpty() || w in keywords.value) return
        val updated = keywords.value + w
        repo.prefs.keywords = updated
        keywords.update { updated }
    }

    fun removeKeyword(word: String) {
        val updated = keywords.value - word
        repo.prefs.keywords = updated
        keywords.value = updated
    }

    fun setInterval(minutes: Int) {
        repo.prefs.intervalMinutes = minutes
        interval.value = minutes
        SyncScheduler.schedule(getApplication(), minutes)
        status.value = "Sync interval set to ${minutes}m"
    }

    fun setOtaUrl(url: String) {
        repo.prefs.otaManifestUrl = url.trim()
        otaUrl.value = url.trim()
    }
}
