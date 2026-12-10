package com.grandpagimli.secpulse.ui.feed

import android.text.format.DateUtils
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.grandpagimli.secpulse.data.db.ArticleEntity
import com.grandpagimli.secpulse.ui.MainViewModel
import com.grandpagimli.secpulse.ui.components.MaturityBadge
import com.grandpagimli.secpulse.ui.components.MonoChip

enum class FeedFilter(val label: String) {
    ALL("All"),
    ACTIVE("Active / KEV"),
    POC_HIGH("PoC / High Risk"),
    ENTRA_AD("Entra & AD"),
    M365_AZURE("M365 & Azure"),
    WIN_IIS("Windows & IIS"),
    KB_REGRESSION("KB Regressions");

    fun matches(a: ArticleEntity): Boolean {
        val m = a.maturityEnum()
        val text = "${a.title} ${a.summary}".lowercase()
        return when (this) {
            ALL -> true
            ACTIVE -> a.kevMatch || m.name == "ACTIVE_EXPLOITATION"
            POC_HIGH -> m.name == "PUBLIC_POC_AVAILABLE" || m.name == "HIGH_EXPLOIT_LIKELIHOOD"
            ENTRA_AD -> listOf("entra", "active directory", "kerberos", "ldap", "azure ad", "domain controller", "lsass", "syncjack")
                .any { it in text }
            M365_AZURE -> listOf("microsoft 365", "m365", "office 365", "azure", "exchange", "sharepoint", "teams", "intune", "outlook", "owa")
                .any { it in text }
            WIN_IIS -> listOf("windows", "iis", ".net", "hyper-v", "rdp", "powershell", "win32", "kernel")
                .any { it in text }
            KB_REGRESSION -> m.name == "PATCH_REGRESSION_RISK"
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun IntelFeedScreen(vm: MainViewModel, onOpen: (String) -> Unit, modifier: Modifier = Modifier) {
    val articles by vm.articles.collectAsState()
    val query by vm.query.collectAsState()
    val filter by vm.filter.collectAsState()
    val syncing by vm.syncing.collectAsState()

    Column(modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("Triage Feed") },
            actions = {
                if (syncing) {
                    CircularProgressIndicator(Modifier.padding(end = 16.dp).size(24.dp), strokeWidth = 2.dp)
                } else {
                    IconButton(onClick = { vm.sync() }) { Icon(Icons.Filled.Sync, contentDescription = "Sync now") }
                }
            },
        )
        OutlinedTextField(
            value = query,
            onValueChange = { vm.query.value = it },
            singleLine = true,
            leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
            placeholder = { Text("Search title, CVE, KB…") },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp),
        )
        LazyRow(
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(FeedFilter.entries.toList()) { f ->
                FilterChip(selected = f == filter, onClick = { vm.filter.value = f }, label = { Text(f.label) })
            }
        }
        if (articles.isEmpty()) {
            Text(
                if (syncing) "Syncing feeds…" else "No items. Pull a sync or adjust filters.",
                modifier = Modifier.padding(24.dp),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        LazyColumn(
            contentPadding = PaddingValues(12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxSize(),
        ) {
            items(articles, key = { it.id }) { a -> ArticleCard(a, onClick = { onOpen(a.id) }) }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ArticleCard(a: ArticleEntity, onClick: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MaturityBadge(a.maturityEnum())
                Text(
                    "${a.feedName} · " + DateUtils.getRelativeTimeSpanString(
                        a.publishedAt, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS,
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(a.title, style = MaterialTheme.typography.titleSmall, maxLines = 3, overflow = TextOverflow.Ellipsis)
            val chips = a.cveList().take(4) + a.kbList().take(3)
            if (chips.isNotEmpty()) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    chips.forEach { MonoChip(it) }
                }
            }
            val pbCount = a.playbookIdList().size
            val epss = a.epssPercentile?.let { " · EPSS p${(it * 100).toInt()}" } ?: ""
            Text(
                "$pbCount playbook${if (pbCount == 1) "" else "s"} matched$epss",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.secondary,
            )
        }
    }
}
