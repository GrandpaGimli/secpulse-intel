package com.grandpagimli.secpulse.ui.kb

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.grandpagimli.secpulse.data.db.FullPlaybook
import com.grandpagimli.secpulse.domain.Platforms
import com.grandpagimli.secpulse.ui.MainViewModel
import com.grandpagimli.secpulse.ui.components.CopyableCodeBlock
import com.grandpagimli.secpulse.ui.components.IocChipRow
import com.grandpagimli.secpulse.ui.components.SectionTitle

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KbBrowserScreen(vm: MainViewModel, modifier: Modifier = Modifier) {
    val playbooks by vm.playbooks.collectAsState()
    var query by rememberSaveable { mutableStateOf("") }
    var expandedId by rememberSaveable { mutableStateOf<String?>(null) }

    val shown = remember(playbooks, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) playbooks else playbooks.filter { pb ->
            pb.playbook.title.lowercase().contains(q) ||
                pb.playbook.id.lowercase().contains(q) ||
                pb.playbook.description.lowercase().contains(q) ||
                pb.queries.any { it.query.lowercase().contains(q) || it.title.lowercase().contains(q) } ||
                pb.triggers.any { it.triggerValue.lowercase().contains(q) }
        }
    }

    Column(modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("Playbook KB (${playbooks.size})") },
            actions = {
                IconButton(onClick = { vm.syncKb() }) { Icon(Icons.Filled.Sync, contentDescription = "Sync KB (OTA)") }
            },
        )
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            singleLine = true,
            leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
            placeholder = { Text("Search playbooks, queries, CVEs…") },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
        )
        LazyColumn(
            contentPadding = PaddingValues(12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxSize(),
        ) {
            items(shown, key = { it.playbook.id }) { pb ->
                PlaybookCard(pb, expanded = expandedId == pb.playbook.id) {
                    expandedId = if (expandedId == pb.playbook.id) null else pb.playbook.id
                }
            }
        }
    }
}

@Composable
private fun PlaybookCard(pb: FullPlaybook, expanded: Boolean, onToggle: () -> Unit) {
    var platform by rememberSaveable(pb.playbook.id) { mutableStateOf(Platforms.CS_CQL) }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(Modifier.fillMaxWidth().clickable(onClick = onToggle)) {
                Text(pb.playbook.id, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                Text(pb.playbook.title, style = MaterialTheme.typography.titleSmall)
                Text(
                    pb.playbook.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = if (expanded) Int.MAX_VALUE else 2,
                )
            }
            if (expanded) {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(Platforms.ALL) { p ->
                        FilterChip(selected = p == platform, onClick = { platform = p }, label = { Text(Platforms.label(p)) })
                    }
                }
                pb.queries.filter { it.platform == platform }.forEach { q ->
                    CopyableCodeBlock(title = q.title, code = q.query, note = q.fpNotes)
                }
                SectionTitle("Mitigation")
                Text(pb.playbook.mitigation, style = MaterialTheme.typography.bodyMedium)
                if (pb.playbook.remediationList().isNotEmpty()) {
                    SectionTitle("Remediation checklist")
                    pb.playbook.remediationList().forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium) }
                }
                if (pb.iocs.isNotEmpty()) {
                    IocChipRow("Baseline IOCs", pb.iocs.map { "${it.type}: ${it.value}" })
                }
                if (pb.playbook.powershell.isNotBlank()) {
                    CopyableCodeBlock(title = "PowerShell verify / remediate", code = pb.playbook.powershell, buttonLabel = "Copy Script")
                }
            }
        }
    }
}
