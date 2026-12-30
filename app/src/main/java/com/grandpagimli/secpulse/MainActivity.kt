package com.grandpagimli.secpulse

import android.Manifest
import android.content.Context
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Book
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.grandpagimli.secpulse.intel.CriticalWatchCoordinator
import com.grandpagimli.secpulse.intel.GitIntelPoller
import com.grandpagimli.secpulse.intel.IntelCluster
import com.grandpagimli.secpulse.intel.IntelDigest
import com.grandpagimli.secpulse.intel.MorningBriefGenerator
import com.grandpagimli.secpulse.intel.SyncCadence
import com.grandpagimli.secpulse.intel.TriageStateStore
import com.grandpagimli.secpulse.intel.TriageStatus
import com.grandpagimli.secpulse.ui.MainViewModel
import com.grandpagimli.secpulse.ui.components.MorningBriefCard
import com.grandpagimli.secpulse.ui.components.SecPulseTopControlStrip
import com.grandpagimli.secpulse.ui.components.ThemeSelectorSheet
import com.grandpagimli.secpulse.ui.detail.TacticalDetailScreen
import com.grandpagimli.secpulse.ui.feed.IntelFeedScreen
import com.grandpagimli.secpulse.ui.kb.KbBrowserScreen
import com.grandpagimli.secpulse.ui.settings.SettingsScreen
import com.grandpagimli.secpulse.ui.theme.AppThemePreset
import com.grandpagimli.secpulse.ui.theme.SecPulseDynamicTheme

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val prefs = remember { getSharedPreferences("secpulse_ui_prefs", Context.MODE_PRIVATE) }
            var themePreset by remember {
                val saved = prefs.getString("theme_preset", AppThemePreset.AUTO_HOLIDAY.name)
                mutableStateOf(
                    runCatching { AppThemePreset.valueOf(saved ?: AppThemePreset.AUTO_HOLIDAY.name) }
                        .getOrDefault(AppThemePreset.AUTO_HOLIDAY)
                )
            }
            var randomSeed by remember {
                mutableStateOf(prefs.getLong("random_seed", 20261211L))
            }

            SecPulseDynamicTheme(preset = themePreset, randomSeed = randomSeed) {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    SecPulseRoot(
                        vm = vm,
                        themePreset = themePreset,
                        randomSeed = randomSeed,
                        onSelectPreset = { next ->
                            themePreset = next
                            prefs.edit().putString("theme_preset", next.name).apply()
                        },
                        onRollRandomTheme = { seed ->
                            randomSeed = seed
                            themePreset = AppThemePreset.RANDOM_SEED
                            prefs.edit()
                                .putLong("random_seed", seed)
                                .putString("theme_preset", AppThemePreset.RANDOM_SEED.name)
                                .apply()
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun SecPulseRoot(
    vm: MainViewModel,
    themePreset: AppThemePreset,
    randomSeed: Long,
    onSelectPreset: (AppThemePreset) -> Unit,
    onRollRandomTheme: (Long) -> Unit
) {
    val context = LocalContext.current
    val uiPrefs = remember { context.getSharedPreferences("secpulse_ui_prefs", Context.MODE_PRIVATE) }
    val coordinator = remember {
        CriticalWatchCoordinator(
            poller = GitIntelPoller(),
            triageStore = TriageStateStore(context.applicationContext),
            database = com.grandpagimli.secpulse.data.db.SecPulseDatabase.get(context.applicationContext)
        )
    }

    var tab by rememberSaveable { mutableStateOf(0) }
    var openId by rememberSaveable { mutableStateOf<String?>(null) }
    var showThemeSheet by rememberSaveable { mutableStateOf(false) }
    var showLookupSheet by rememberSaveable { mutableStateOf(false) }
    var showGitDigestSheet by rememberSaveable { mutableStateOf(false) }
    var briefExpanded by rememberSaveable { mutableStateOf(false) }

    val snackbar = remember { SnackbarHostState() }
    val status by vm.status.collectAsState()
    val cadence by coordinator.cadence.collectAsState()
    val isSyncing by coordinator.isSyncing.collectAsState()
    val digest by coordinator.digest.collectAsState()
    val gitError by coordinator.lastError.collectAsState()

    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= 33) {
            permissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val savedCadence = runCatching {
            SyncCadence.valueOf(uiPrefs.getString("sync_cadence", SyncCadence.NORMAL_60M.name)!!)
        }.getOrDefault(SyncCadence.NORMAL_60M)
        coordinator.setCadence(savedCadence)
    }
    LaunchedEffect(status) {
        status?.let {
            snackbar.showSnackbar(it)
            vm.clearStatus()
        }
    }
    LaunchedEffect(gitError) {
        gitError?.let { snackbar.showSnackbar("Git Digest: $it") }
    }

    val detailId = openId
    if (detailId != null) {
        BackHandler { openId = null }
        Scaffold(snackbarHost = { SnackbarHost(snackbar) }) { pad ->
            Box(Modifier.padding(pad)) { TacticalDetailScreen(vm, detailId, onBack = { openId = null }) }
        }
        return
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            SecPulseTopControlStrip(
                cadence = cadence,
                isSyncing = isSyncing,
                lastSyncLabel = digest?.generatedAt?.take(19)?.replace("T", " ") ?: "Tap Poll Git Now",
                onPollGitNow = {
                    coordinator.pollNow()
                    vm.sync()
                    vm.syncKb()
                },
                onToggleCritical15m = {
                    val next = if (cadence == SyncCadence.CRITICAL_15M) SyncCadence.NORMAL_60M else SyncCadence.CRITICAL_15M
                    coordinator.setCadence(next)
                    uiPrefs.edit().putString("sync_cadence", next.name).apply()
                    vm.setInterval(if (next == SyncCadence.CRITICAL_15M) 15 else 60)
                },
                onOpenThemeSheet = { showThemeSheet = true },
                onOpenArtifactLookup = { showLookupSheet = true }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Filled.Shield, null) },
                    label = { Text("Triage Feed") }
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.Filled.Book, null) },
                    label = { Text("Playbook KB") }
                )
                NavigationBarItem(
                    selected = tab == 2,
                    onClick = { tab = 2 },
                    icon = { Icon(Icons.Filled.Settings, null) },
                    label = { Text("Watchlist") }
                )
            }
        }
    ) { pad ->
        val m = Modifier.padding(pad)
        when (tab) {
            0 -> Column(modifier = m.fillMaxSize()) {
                digest?.let { currentDigest ->
                    val brief = remember(currentDigest) { MorningBriefGenerator.build(currentDigest) }
                    Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            TextButton(onClick = { briefExpanded = !briefExpanded }) {
                                Text(
                                    if (briefExpanded) "Hide Morning Brief ▲"
                                    else "Morning Brief (${brief.emergencyStackHits.size} Urgent · ${brief.kevDueSoon.size} KEV Due) ▼"
                                )
                            }
                            OutlinedButton(
                                onClick = { showGitDigestSheet = true },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp)
                            ) {
                                Text("Git Digest (${currentDigest.stackRelevantCount})")
                            }
                        }
                        if (briefExpanded) {
                            MorningBriefCard(brief = brief)
                        }
                    }
                }
                IntelFeedScreen(vm, onOpen = { openId = it }, modifier = Modifier.weight(1f))
            }
            1 -> KbBrowserScreen(vm, modifier = m)
            else -> SettingsScreen(vm, modifier = m)
        }
    }

    if (showThemeSheet) {
        ThemeSelectorSheet(
            currentPreset = themePreset,
            randomSeed = randomSeed,
            onSelectPreset = onSelectPreset,
            onRollRandomTheme = onRollRandomTheme,
            onDismiss = { showThemeSheet = false }
        )
    }

    if (showLookupSheet) {
        com.grandpagimli.secpulse.ui.digest.ArtifactLookupSheetV3(
            coordinator = coordinator,
            digest = digest,
            onUpdateNotes = { cluster, notes -> coordinator.updateNotes(cluster, notes) },
            onDismiss = { showLookupSheet = false }
        )
    }

    if (showGitDigestSheet && digest != null) {
        com.grandpagimli.secpulse.ui.digest.GitDigestTriageSheetV3(
            digest = digest!!,
            isSyncing = isSyncing,
            lastError = gitError,
            onPollNow = { coordinator.pollNow() },
            onUpdateStatus = { cluster, newStatus -> coordinator.updateTriage(cluster, newStatus) },
            onUpdateNotes = { cluster, notes -> coordinator.updateNotes(cluster, notes) },
            onDismiss = { showGitDigestSheet = false }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun GitDigestTriageSheet(
    digest: IntelDigest,
    onUpdateStatus: (IntelCluster, TriageStatus) -> Unit,
    onDismiss: () -> Unit
) {
    var showNonStack by remember { mutableStateOf(false) }
    val visibleClusters = remember(digest, showNonStack) {
        digest.clusters.filter { showNonStack || it.isStackRelevant }
    }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Git Intel Digest", style = MaterialTheme.typography.titleLarge)
                FilterChip(
                    selected = showNonStack,
                    onClick = { showNonStack = !showNonStack },
                    label = { Text("Other Vendors (${digest.filteredNoiseCount})") }
                )
            }
            Text(
                text = "Stack-matched: ${digest.stackRelevantCount} · Total clustered: ${digest.totalClusters}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(8.dp))

            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                contentPadding = PaddingValues(bottom = 24.dp),
                modifier = Modifier.height(460.dp)
            ) {
                items(visibleClusters, key = { it.clusterKey }) { cluster ->
                    DigestClusterCard(
                        cluster = cluster,
                        onUpdateStatus = { status -> onUpdateStatus(cluster, status) }
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ArtifactLookupSheet(
    coordinator: CriticalWatchCoordinator,
    digest: IntelDigest?,
    onDismiss: () -> Unit
) {
    var query by remember { mutableStateOf("") }
    val matches = remember(query, digest) { coordinator.lookupArtifact(query) }
    val iocMatches = remember(query, digest) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) emptyList()
        else digest?.recentIocs.orEmpty().filter {
            it.ioc.lowercase().contains(q) || it.malware.lowercase().contains(q)
        }
    }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("Bottom-Up Artifact Lookup", style = MaterialTheme.typography.titleLarge)
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                singleLine = true,
                label = { Text("Paste CVE, KB, CWE, process (w3wp), or IP/hash") },
                modifier = Modifier.fillMaxWidth()
            )

            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(bottom = 24.dp),
                modifier = Modifier.height(400.dp)
            ) {
                items(matches, key = { it.clusterKey }) { cluster ->
                    DigestClusterCard(
                        cluster = cluster,
                        onUpdateStatus = { status -> coordinator.updateTriage(cluster, status) }
                    )
                }
                if (iocMatches.isNotEmpty()) {
                    item {
                        HorizontalDivider()
                        Text("ThreatFox IOC Hits (${iocMatches.size})", style = MaterialTheme.typography.titleSmall)
                    }
                    items(iocMatches, key = { "${it.ioc}_${it.firstSeen}" }) { ioc ->
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Text(ioc.ioc, fontWeight = FontWeight.Bold)
                                Text(
                                    "${ioc.malware} (${ioc.type}) · Confidence ${ioc.confidence}%",
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DigestClusterCard(
    cluster: IntelCluster,
    onUpdateStatus: (TriageStatus) -> Unit
) {
    val uriHandler = LocalUriHandler.current
    Card(
        colors = CardDefaults.cardColors(
            containerColor = if (cluster.triageStatus == TriageStatus.PATCHED) {
                MaterialTheme.colorScheme.surface
            } else {
                MaterialTheme.colorScheme.surfaceVariant
            }
        ),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "[${cluster.priorityScore} pts] ${cluster.clusterKey}",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "${cluster.sources.size} src · ${cluster.triageStatus.name}",
                    style = MaterialTheme.typography.labelSmall
                )
            }
            Text(cluster.headline, style = MaterialTheme.typography.titleSmall)
            if (cluster.reasonBadges.isNotEmpty()) {
                Text(
                    text = cluster.reasonBadges.joinToString(" · "),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.secondary
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FilterChip(
                    selected = cluster.triageStatus == TriageStatus.TRACKING,
                    onClick = { onUpdateStatus(TriageStatus.TRACKING) },
                    label = { Text("Tracking") }
                )
                FilterChip(
                    selected = cluster.triageStatus == TriageStatus.PATCHED,
                    onClick = { onUpdateStatus(TriageStatus.PATCHED) },
                    label = { Text("Patched") }
                )
                cluster.links.firstOrNull()?.let { link ->
                    TextButton(onClick = { runCatching { uriHandler.openUri(link) } }) {
                        Text("Source")
                    }
                }
            }
        }
    }
}
