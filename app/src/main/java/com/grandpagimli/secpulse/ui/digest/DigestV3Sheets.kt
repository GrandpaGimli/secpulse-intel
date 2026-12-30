package com.grandpagimli.secpulse.ui.digest

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.grandpagimli.secpulse.intel.CriticalWatchCoordinator
import com.grandpagimli.secpulse.intel.IntelCluster
import com.grandpagimli.secpulse.intel.IntelDigest
import com.grandpagimli.secpulse.intel.ThreatIoc
import com.grandpagimli.secpulse.intel.TriageStatus

private enum class DigestLaneFilter(val label: String) {
    FLASH("Flash"),
    STACK("Stack"),
    ALL("All Active"),
    QUIET("Quiet"),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GitDigestTriageSheetV3(
    digest: IntelDigest,
    isSyncing: Boolean,
    lastError: String?,
    onPollNow: () -> Unit,
    onUpdateStatus: (IntelCluster, TriageStatus) -> Unit,
    onUpdateNotes: (IntelCluster, String) -> Unit,
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var lane by remember { mutableStateOf(DigestLaneFilter.STACK) }
    var search by remember { mutableStateOf("") }

    val counts = remember(digest) {
        mapOf(
            DigestLaneFilter.FLASH to digest.clusters.count { it.alertLane == "FLASH" && it.triageStatus.isActive() },
            DigestLaneFilter.STACK to digest.clusters.count { it.isStackRelevant && it.triageStatus.isActive() },
            DigestLaneFilter.ALL to digest.clusters.count { it.triageStatus.isActive() },
            DigestLaneFilter.QUIET to digest.clusters.count { it.triageStatus.isQuietTerminal() },
        )
    }

    val visibleClusters = remember(digest, lane, search) {
        val q = search.trim().lowercase()
        digest.clusters.filter { c ->
            val laneMatch = when (lane) {
                DigestLaneFilter.FLASH -> c.alertLane == "FLASH" && c.triageStatus.isActive()
                DigestLaneFilter.STACK -> c.isStackRelevant && c.triageStatus.isActive()
                DigestLaneFilter.ALL -> c.triageStatus.isActive()
                DigestLaneFilter.QUIET -> c.triageStatus.isQuietTerminal()
            }
            val textMatch = q.isEmpty() ||
                c.clusterKey.lowercase().contains(q) ||
                c.headline.lowercase().contains(q) ||
                c.relatedCves.any { it.lowercase().contains(q) } ||
                c.matchedTags.any { it.lowercase().contains(q) } ||
                c.analystNotes.lowercase().contains(q)
            laneMatch && textMatch
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .fillMaxHeight(0.92f)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("SOC Intel Digest", style = MaterialTheme.typography.titleLarge)
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Icon(
                            imageVector = if (digest.signatureVerified) Icons.Filled.Security else Icons.Filled.Warning,
                            contentDescription = null,
                            modifier = Modifier.size(14.dp),
                            tint = if (digest.signatureVerified) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                        )
                        Text(
                            text = buildString {
                                append(if (digest.signatureVerified) "Ed25519 verified" else "Unverified")
                                append(" · ${digest.kevCount} KEV · ${digest.forensicTriageCount} BOD")
                                if (digest.sigmaMatchedCount > 0) append(" · ${digest.sigmaMatchedCount} Sigma")
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                IconButton(onClick = onPollNow, enabled = !isSyncing) {
                    if (isSyncing) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Filled.Refresh, contentDescription = "Refresh digest")
                    }
                }
            }

            lastError?.let { err ->
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(8.dp),
                    )
                }
            }

            if (digest.sourcesStatus.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    digest.sourcesStatus.forEach { src ->
                        val chipColor = when {
                            src.status == "ok" -> MaterialTheme.colorScheme.secondaryContainer
                            src.status.startsWith("skipped") -> MaterialTheme.colorScheme.surfaceVariant
                            else -> MaterialTheme.colorScheme.errorContainer
                        }
                        Surface(
                            color = chipColor,
                            shape = RoundedCornerShape(6.dp),
                        ) {
                            val label = if (src.status == "ok") "${src.name}: ${src.count}" else "${src.name}: ${src.status.substringBefore('_')}"
                            Text(
                                text = label,
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            )
                        }
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                DigestLaneFilter.entries.forEach { f ->
                    FilterChip(
                        selected = lane == f,
                        onClick = { lane = f },
                        label = { Text("${f.label} (${counts[f] ?: 0})") },
                    )
                }
            }

            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                singleLine = true,
                placeholder = { Text("Filter CVE, vendor, tag, or note") },
                modifier = Modifier.fillMaxWidth(),
            )

            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                contentPadding = PaddingValues(bottom = 28.dp),
                modifier = Modifier.weight(1f),
            ) {
                if (visibleClusters.isEmpty()) {
                    item {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 32.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = "No clusters in ${lane.label}",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                } else {
                    items(visibleClusters, key = { it.clusterKey }) { cluster ->
                        DigestClusterCardV3(
                            cluster = cluster,
                            onUpdateStatus = { st -> onUpdateStatus(cluster, st) },
                            onUpdateNotes = { notes -> onUpdateNotes(cluster, notes) },
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ArtifactLookupSheetV3(
    coordinator: CriticalWatchCoordinator,
    digest: IntelDigest?,
    onUpdateNotes: (IntelCluster, String) -> Unit,
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var query by remember { mutableStateOf("") }
    val matches = remember(query, digest) { coordinator.lookupArtifact(query) }
    val iocMatches = remember(query, digest) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) digest?.recentIocs.orEmpty().take(20)
        else digest?.recentIocs.orEmpty().filter {
            it.ioc.lowercase().contains(q) ||
                it.defanged.lowercase().contains(q) ||
                it.malware.lowercase().contains(q) ||
                it.type.lowercase().contains(q) ||
                it.source.lowercase().contains(q)
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .fillMaxHeight(0.88f)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text("Bottom-Up Artifact Lookup", style = MaterialTheme.typography.titleLarge)
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                singleLine = true,
                label = { Text("CVE, CWE, product, note, IP, URL, or malware") },
                modifier = Modifier.fillMaxWidth(),
            )

            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(bottom = 28.dp),
                modifier = Modifier.weight(1f),
            ) {
                if (matches.isNotEmpty()) {
                    item {
                        Text(
                            text = "Cluster Hits (${matches.size})",
                            style = MaterialTheme.typography.titleSmall,
                        )
                    }
                    items(matches, key = { it.clusterKey }) { cluster ->
                        DigestClusterCardV3(
                            cluster = cluster,
                            onUpdateStatus = { st -> coordinator.updateTriage(cluster, st) },
                            onUpdateNotes = { notes -> onUpdateNotes(cluster, notes) },
                        )
                    }
                }
                if (iocMatches.isNotEmpty()) {
                    item {
                        if (matches.isNotEmpty()) HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                        Text(
                            text = if (query.isBlank()) "Recent IOCs (${iocMatches.size})" else "IOC Hits (${iocMatches.size})",
                            style = MaterialTheme.typography.titleSmall,
                        )
                    }
                    items(iocMatches, key = { "${it.source}_${it.ioc}_${it.firstSeen}" }) { ioc ->
                        DefangedIocCard(ioc)
                    }
                }
                if (matches.isEmpty() && iocMatches.isEmpty()) {
                    item {
                        Text(
                            text = if (query.isBlank()) "No IOCs loaded yet (add ABUSECH_AUTH_KEY to enable ThreatFox & URLhaus)." else "No matches for \"$query\".",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(vertical = 16.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun DigestClusterCardV3(
    cluster: IntelCluster,
    onUpdateStatus: (TriageStatus) -> Unit,
    onUpdateNotes: (String) -> Unit,
) {
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    var expanded by remember(cluster.clusterKey) { mutableStateOf(false) }
    var draftNotes by remember(cluster.clusterKey, cluster.analystNotes) { mutableStateOf(cluster.analystNotes) }

    val cardContainer = when {
        cluster.forensicTriage && cluster.triageStatus.isActive() -> MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.45f)
        cluster.triageStatus.isQuietTerminal() -> MaterialTheme.colorScheme.surface
        else -> MaterialTheme.colorScheme.surfaceVariant
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = cardContainer),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "[${cluster.priorityScore}] ${cluster.clusterKey}",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = if (cluster.forensicTriage) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = "${cluster.priorityTier.replace('_', ' ')} · ${cluster.sources.size} src",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (cluster.isDeltaEscalated || cluster.hasTextUpdate || cluster.inEuvdKev || cluster.inVulncheckKev || cluster.ssvc.isActive || cluster.ssvc.isAutoTotal || cluster.detectionRules.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    if (cluster.isDeltaEscalated) MiniPill("REOPENED: Escalated", error = true)
                    if (cluster.hasTextUpdate) MiniPill("Advisory text updated")
                    if (cluster.inCisaKev) MiniPill("CISA KEV", error = cluster.forensicTriage)
                    if (cluster.inEuvdKev) MiniPill("EU KEV")
                    if (cluster.inVulncheckKev) MiniPill("VC KEV")
                    if (cluster.ssvc.isActive) MiniPill("SSVC: Active", error = true)
                    if (cluster.ssvc.isAutoTotal) MiniPill("Auto+Total")
                    if (cluster.knownRansomware.equals("Known", ignoreCase = true)) MiniPill("Ransomware", error = true)
                    if (cluster.epssScore > 0.0) MiniPill("EPSS ${(cluster.epssScore * 100).toInt()}%")
                    if (cluster.detectionRules.isNotEmpty()) MiniPill("${cluster.detectionRules.size} Sigma")
                }
            }

            Text(cluster.headline, style = MaterialTheme.typography.titleSmall)

            if (cluster.reasonBadges.isNotEmpty()) {
                Text(
                    text = cluster.reasonBadges.joinToString(" · "),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.secondary,
                )
            }

            // 6-state triage laid out in 2 compact phone-friendly rows of 3
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(TriageStatus.NEW, TriageStatus.INVESTIGATING, TriageStatus.TRACKING).forEach { st ->
                        FilterChip(
                            selected = cluster.triageStatus == st,
                            onClick = { onUpdateStatus(st) },
                            label = { Text(st.displayLabel, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(TriageStatus.MITIGATED, TriageStatus.PATCHED, TriageStatus.NOT_APPLICABLE).forEach { st ->
                        FilterChip(
                            selected = cluster.triageStatus == st,
                            onClick = { onUpdateStatus(st) },
                            label = { Text(st.displayLabel, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(onClick = { expanded = !expanded }) {
                    Icon(
                        imageVector = if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.size(4.dp))
                    Text(if (expanded) "Hide Intel & Notes" else "Intel, Queries & Notes")
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    cluster.links.firstOrNull()?.let { link ->
                        TextButton(onClick = { runCatching { uriHandler.openUri(link) } }) {
                            Icon(Icons.Filled.OpenInNew, null, Modifier.size(14.dp))
                            Spacer(Modifier.size(4.dp))
                            Text("Source")
                        }
                    }
                }
            }

            if (expanded) {
                HorizontalDivider()
                if (cluster.summary.isNotBlank()) {
                    Text(cluster.summary, style = MaterialTheme.typography.bodySmall)
                }
                if (cluster.reopenReasons.isNotEmpty()) {
                    Text(
                        text = "Escalation triggers: ${cluster.reopenReasons.joinToString(", ")}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                if (cluster.kevRequiredAction.isNotBlank()) {
                    Text("KEV Required Action", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                    Text(cluster.kevRequiredAction, style = MaterialTheme.typography.bodySmall)
                }
                if (cluster.kevDueDate != null || cluster.kevDateAdded != null) {
                    Text(
                        text = "KEV added: ${cluster.kevDateAdded ?: "n/a"} · Due: ${cluster.kevDueDate ?: "n/a"}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (cluster.bod2604Checklist.isNotEmpty()) {
                    Text(
                        text = "BOD 26-04 Forensic Triage Steps",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.error,
                    )
                    cluster.bod2604Checklist.forEach { step ->
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(Icons.Filled.CheckCircle, null, Modifier.size(14.dp).padding(top = 2.dp))
                            Text(
                                text = "${step.step}. ${step.phase} (${step.window}): ${step.action}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
                if (cluster.detectionRules.isNotEmpty()) {
                    Text("SigmaHQ / EDR Queries", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                    cluster.detectionRules.forEach { rule ->
                        Surface(
                            color = MaterialTheme.colorScheme.surface,
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(8.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Icon(Icons.Filled.Code, null, Modifier.size(14.dp))
                                    Text(rule.title, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                                }
                                Row(
                                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    rule.queries.forEach { (dialect, queryText) ->
                                        AssistChip(
                                            onClick = { copyToClipboard(context, "${dialect.uppercase()} query", queryText) },
                                            label = { Text("Copy ${dialect.uppercase()}") },
                                            leadingIcon = { Icon(Icons.Filled.ContentCopy, null, Modifier.size(14.dp)) },
                                        )
                                    }
                                    if (rule.rawYaml.isNotBlank()) {
                                        AssistChip(
                                            onClick = { copyToClipboard(context, "Sigma YAML", rule.rawYaml) },
                                            label = { Text("Copy YAML") },
                                            leadingIcon = { Icon(Icons.Filled.ContentCopy, null, Modifier.size(14.dp)) },
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
                if (cluster.iaLinks.isNotEmpty()) {
                    Text("Initial Access / PoC Refs", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                    cluster.iaLinks.forEach { url ->
                        TextButton(
                            onClick = { runCatching { uriHandler.openUri(url) } },
                            contentPadding = PaddingValues(0.dp),
                        ) {
                            Text(url, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                if (cluster.relatedCves.size > 1) {
                    Text(
                        text = "Related CVEs: ${cluster.relatedCves.joinToString(", ")}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                OutlinedTextField(
                    value = draftNotes,
                    onValueChange = { draftNotes = it },
                    label = { Text("Analyst notes (saved in Room)") },
                    minLines = 2,
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    Button(
                        onClick = { onUpdateNotes(draftNotes) },
                        enabled = draftNotes != cluster.analystNotes,
                    ) {
                        Text("Save Note")
                    }
                }
            }
        }
    }
}

@Composable
private fun DefangedIocCard(ioc: ThreatIoc) {
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = ioc.defanged,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                text = "${ioc.source} · ${ioc.malware.ifBlank { "Unknown" }} (${ioc.type}) · ${ioc.confidence}%",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                OutlinedButton(
                    onClick = { copyToClipboard(context, "defanged IOC", ioc.defanged) },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                ) {
                    Text("Copy Defanged", style = MaterialTheme.typography.labelSmall)
                }
                OutlinedButton(
                    onClick = { copyToClipboard(context, "raw IOC", ioc.ioc) },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                ) {
                    Text("Copy Raw", style = MaterialTheme.typography.labelSmall)
                }
                if (ioc.vtUrl.isNotBlank()) {
                    TextButton(onClick = { runCatching { uriHandler.openUri(ioc.vtUrl) } }) {
                        Text("VT", style = MaterialTheme.typography.labelSmall)
                    }
                }
                if (ioc.greynoiseUrl.isNotBlank()) {
                    TextButton(onClick = { runCatching { uriHandler.openUri(ioc.greynoiseUrl) } }) {
                        Text("GreyNoise", style = MaterialTheme.typography.labelSmall)
                    }
                }
                if (ioc.shodanUrl.isNotBlank()) {
                    TextButton(onClick = { runCatching { uriHandler.openUri(ioc.shodanUrl) } }) {
                        Text("Shodan", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
    }
}

@Composable
private fun MiniPill(text: String, error: Boolean = false) {
    Surface(
        color = if (error) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.secondaryContainer,
        shape = RoundedCornerShape(4.dp),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = if (error) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onSecondaryContainer,
            modifier = Modifier
                .background(if (error) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.secondaryContainer)
                .padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "Copied $label", Toast.LENGTH_SHORT).show()
}
