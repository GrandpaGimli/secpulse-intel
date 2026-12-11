package com.grandpagimli.secpulse.ui.components

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.grandpagimli.secpulse.intel.MorningBriefSummary
import com.grandpagimli.secpulse.intel.SyncCadence
import com.grandpagimli.secpulse.ui.theme.AppThemePreset
import com.grandpagimli.secpulse.ui.theme.LocalSecPulseColors
import kotlin.random.Random

@Composable
fun SecPulseTopControlStrip(
    cadence: SyncCadence,
    isSyncing: Boolean,
    lastSyncLabel: String,
    onPollGitNow: () -> Unit,
    onToggleCritical15m: () -> Unit,
    onOpenThemeSheet: () -> Unit,
    onOpenArtifactLookup: () -> Unit
) {
    val ext = LocalSecPulseColors.current

    Surface(tonalElevation = 2.dp, modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "${ext.headerAccentIcon} SecPulse",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilledTonalButton(
                        onClick = onPollGitNow,
                        enabled = !isSyncing,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        Text(if (isSyncing) "Polling Git..." else "Poll Git Now")
                    }
                    OutlinedButton(
                        onClick = onOpenThemeSheet,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        Text("Theme")
                    }
                }
            }

            Spacer(Modifier.height(6.dp))

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                FilterChip(
                    selected = cadence == SyncCadence.CRITICAL_15M,
                    onClick = onToggleCritical15m,
                    label = {
                        Text(
                            if (cadence == SyncCadence.CRITICAL_15M) "15m Critical Watch: ON"
                            else "15m Watch: OFF"
                        )
                    }
                )
                AssistChip(
                    onClick = onOpenArtifactLookup,
                    label = { Text("Lookup CVE / KB / IOC") }
                )
            }
            Text(
                text = "Git Digest: $lastSyncLabel",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
fun MorningBriefCard(brief: MorningBriefSummary, modifier: Modifier = Modifier) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = "Stack Morning Brief",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "Emergencies: ${brief.emergencyStackHits.size} · KEV Due Soon: ${brief.kevDueSoon.size} · EPSS Spikes: ${brief.epssSpikes.size}",
                style = MaterialTheme.typography.bodyMedium
            )
            brief.emergencyStackHits.forEach { hit ->
                Text(
                    text = "• [${hit.primaryCve ?: "ALERT"}] ${hit.headline}",
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 2
                )
            }
            Text(
                text = "${brief.totalReviewed} clusters reviewed · ${brief.outsideStackMuted} non-stack muted · ${brief.patchedMuted} patched",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ThemeSelectorSheet(
    currentPreset: AppThemePreset,
    randomSeed: Long,
    onSelectPreset: (AppThemePreset) -> Unit,
    onRollRandomTheme: (Long) -> Unit,
    onDismiss: () -> Unit
) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("SecPulse UI Themes", style = MaterialTheme.typography.titleLarge)

            AppThemePreset.entries.chunked(2).forEach { pair ->
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    pair.forEach { preset ->
                        FilterChip(
                            selected = currentPreset == preset,
                            onClick = { onSelectPreset(preset) },
                            label = { Text(preset.displayName) },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Seed: #$randomSeed", style = MaterialTheme.typography.bodySmall)
                Button(onClick = { onRollRandomTheme(Random.nextLong(100_000L, 999_999L)) }) {
                    Text("Roll Random Theme")
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}
