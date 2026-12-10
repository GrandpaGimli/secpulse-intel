package com.grandpagimli.secpulse.ui.detail

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.grandpagimli.secpulse.data.db.ArticleEntity
import com.grandpagimli.secpulse.data.db.KevEntity
import com.grandpagimli.secpulse.domain.IncidentBrief
import com.grandpagimli.secpulse.domain.Platforms
import com.grandpagimli.secpulse.ui.DetailState
import com.grandpagimli.secpulse.ui.MainViewModel
import com.grandpagimli.secpulse.ui.components.CopyableCodeBlock
import com.grandpagimli.secpulse.ui.components.IocChipRow
import com.grandpagimli.secpulse.ui.components.MaturityBadge
import com.grandpagimli.secpulse.ui.components.MonoChip
import com.grandpagimli.secpulse.ui.components.SectionTitle
import com.grandpagimli.secpulse.ui.components.copyToClipboard
import com.grandpagimli.secpulse.ui.components.openUrl
import com.grandpagimli.secpulse.ui.components.shareText
import com.grandpagimli.secpulse.ui.theme.SocColors
import com.grandpagimli.secpulse.ui.theme.maturityColor

private val TABS = listOf("Threat", "IOCs", "EDR Hunts", "Fix & Verify")

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TacticalDetailScreen(vm: MainViewModel, articleId: String, onBack: () -> Unit) {
    val context = LocalContext.current
    val state by remember(articleId) { vm.detail(articleId) }.collectAsState(initial = null)
    var tab by rememberSaveable { mutableStateOf(0) }

    LaunchedEffect(articleId) { vm.enrich(articleId) }

    Column(Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("Incident Detail", maxLines = 1) },
            navigationIcon = {
                IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
            },
            actions = {
                IconButton(
                    enabled = state != null,
                    onClick = {
                        state?.let {
                            shareText(context, "Incident Brief: ${it.article.title}", IncidentBrief.build(it.article, it.kev, it.playbooks))
                        }
                    },
                ) { Icon(Icons.Filled.Share, contentDescription = "Share Incident Brief") }
            },
        )
        val s = state
        if (s == null) {
            Text("Loading…", modifier = Modifier.padding(24.dp))
            return@Column
        }
        Text(
            s.article.title,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            maxLines = 3,
            overflow = TextOverflow.Ellipsis,
        )
        LazyRow(
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(TABS.indices.toList()) { i ->
                FilterChip(selected = tab == i, onClick = { tab = i }, label = { Text(TABS[i]) })
            }
        }
        when (tab) {
            0 -> ThreatTab(s)
            1 -> IocTab(s)
            2 -> HuntTab(s)
            else -> FixTab(s)
        }
    }
}

// ------------------------------------------------------------------ Tab 1

@Composable
private fun ThreatTab(s: DetailState) {
    val context = LocalContext.current
    val a = s.article
    val m = a.maturityEnum()
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            Surface(
                color = maturityColor(m).copy(alpha = 0.15f),
                shape = RoundedCornerShape(8.dp),
                border = BorderStroke(1.dp, maturityColor(m)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    MaturityBadge(m)
                }
            }
        }
        if (s.kev.isNotEmpty()) {
            items(s.kev) { KevCard(it) }
        }
        item {
            SectionTitle("EPSS (FIRST)")
            val p = a.epssPercentile
            if (a.epssScore != null && p != null) {
                Text("Exploit probability %.2f%% · percentile %.0f".format(a.epssScore * 100, p * 100))
                LinearProgressIndicator(
                    progress = { p.toFloat().coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
                    color = if (p >= 0.9) SocColors.Critical else MaterialTheme.colorScheme.primary,
                )
            } else {
                Text(
                    if (a.cves.isBlank()) "No CVE in article." else "No EPSS score yet.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            SectionTitle("Public PoC radar (GitHub)")
            if (a.pocCheckedAt == 0L && a.cves.isNotBlank()) {
                Text("Checking GitHub…", color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else if (a.cves.isBlank()) {
                Text("No CVE to search.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                Text("${a.pocCount} public repositories reference these CVEs")
            }
        }
        items(a.pocUrlList()) { url ->
            TextButton(onClick = { openUrl(context, url) }) {
                Text(url.removePrefix("https://github.com/"), fontFamily = FontFamily.Monospace, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        item {
            SectionTitle("Summary")
            Text(a.summary.ifBlank { "No summary provided by the feed." }, style = MaterialTheme.typography.bodyMedium)
            if (a.cves.isNotBlank() || a.kbs.isNotBlank() || a.mitre.isNotBlank()) {
                Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    (a.cveList() + a.kbList() + a.mitreList()).take(8).forEach { MonoChip(it) }
                }
            }
            OutlinedButton(onClick = { openUrl(context, a.link) }, modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) {
                Text("Open source article")
            }
        }
    }
}

@Composable
private fun KevCard(k: KevEntity) {
    Card(
        colors = CardDefaults.cardColors(containerColor = SocColors.Critical.copy(alpha = 0.10f)),
        border = BorderStroke(1.dp, SocColors.Critical.copy(alpha = 0.6f)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("CISA KEV · ${k.cveID}", fontWeight = FontWeight.Bold, color = SocColors.Critical)
            Text("${k.vendorProject} ${k.product} — ${k.vulnerabilityName}", style = MaterialTheme.typography.bodyMedium)
            Text("Required action: ${k.requiredAction}", style = MaterialTheme.typography.bodySmall)
            Text("Due: ${k.dueDate}  ·  Added: ${k.dateAdded}", style = MaterialTheme.typography.labelSmall)
            Text(
                if (k.ransomwareKnown) "RANSOMWARE: KNOWN CAMPAIGN USE" else "Ransomware use: ${k.knownRansomwareCampaignUse}",
                fontWeight = FontWeight.SemiBold,
                color = if (k.ransomwareKnown) SocColors.Critical else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

// ------------------------------------------------------------------ Tab 2

@Composable
private fun IocTab(s: DetailState) {
    val context = LocalContext.current
    val iocs = remember(s.article.iocJson) { s.article.iocSet() }
    val baseline = s.playbooks.flatMap { pb -> pb.iocs.map { pb.playbook.title to it } }
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = { copyToClipboard(context, "IOCs", (iocs.all() + baseline.map { it.second.value }).distinct().joinToString("\n")) },
                    modifier = Modifier.weight(1f),
                ) { Text("Copy All (Newline)") }
                OutlinedButton(
                    onClick = { shareText(context, "IOC export", IncidentBrief.iocJson(s.article)) },
                    modifier = Modifier.weight(1f),
                ) { Text("Export JSON") }
            }
        }
        if (iocs.isEmpty()) {
            item { Text("No IOCs extracted from this article.", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        items(iocs.categories()) { (label, values) -> IocChipRow(label, values) }
        if (baseline.isNotEmpty()) {
            item { SectionTitle("Playbook baseline artifacts") }
            val grouped = baseline.groupBy({ it.first }, { it.second })
            grouped.forEach { (title, list) ->
                item(key = "baseline-$title") {
                    IocChipRow(title, list.map { "${it.type}: ${it.value}" })
                }
            }
        }
    }
}

// ------------------------------------------------------------------ Tab 3

@Composable
private fun HuntTab(s: DetailState) {
    var platform by rememberSaveable { mutableStateOf(Platforms.CS_CQL) }
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                items(Platforms.ALL) { p ->
                    FilterChip(selected = p == platform, onClick = { platform = p }, label = { Text(Platforms.label(p)) })
                }
            }
        }
        if (s.playbooks.isEmpty()) {
            item { Text("No playbook matched this article.", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        s.playbooks.forEach { pb ->
            val qs = pb.queries.filter { it.platform == platform }
            item(key = "hdr-${pb.playbook.id}") {
                Column {
                    SectionTitle(pb.playbook.title)
                    Text(pb.playbook.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            if (qs.isEmpty()) {
                item(key = "none-${pb.playbook.id}") { Text("No ${Platforms.label(platform)} query for this playbook.") }
            }
            items(qs, key = { "q-${it.rowId}" }) { q ->
                CopyableCodeBlock(title = q.title, code = q.query, note = q.fpNotes)
            }
        }
    }
}

// ------------------------------------------------------------------ Tab 4

@Composable
private fun FixTab(s: DetailState) {
    val checked = remember { mutableStateMapOf<String, Boolean>() }
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        if (s.playbooks.isEmpty()) {
            item { Text("No playbook matched this article.", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        s.playbooks.forEach { pb ->
            item(key = "t-${pb.playbook.id}") { SectionTitle(pb.playbook.title) }
            item(key = "m-${pb.playbook.id}") {
                Card(colors = CardDefaults.cardColors(containerColor = SocColors.Warn.copy(alpha = 0.10f)), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp)) {
                        Text("Immediate mitigation (no patch)", fontWeight = FontWeight.Bold, color = SocColors.Warn)
                        Text(pb.playbook.mitigation, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            items(pb.playbook.remediationList(), key = { "r-${pb.playbook.id}-$it" }) { step ->
                val key = "${pb.playbook.id}:$step"
                Row(verticalAlignment = Alignment.Top) {
                    Checkbox(checked = checked[key] == true, onCheckedChange = { checked[key] = it })
                    Text(step, modifier = Modifier.padding(top = 12.dp), style = MaterialTheme.typography.bodyMedium)
                }
            }
            if (pb.playbook.powershell.isNotBlank()) {
                item(key = "ps-${pb.playbook.id}") {
                    CopyableCodeBlock(title = "PowerShell verify / remediate", code = pb.playbook.powershell, buttonLabel = "Copy Script")
                }
            }
        }
    }
}
