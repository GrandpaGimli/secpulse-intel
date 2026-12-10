package com.grandpagimli.secpulse.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.grandpagimli.secpulse.ui.MainViewModel
import com.grandpagimli.secpulse.ui.components.SectionTitle

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(vm: MainViewModel, modifier: Modifier = Modifier) {
    val feeds by vm.feeds.collectAsState()
    val keywords by vm.keywords.collectAsState()
    val interval by vm.interval.collectAsState()
    val otaUrl by vm.otaUrl.collectAsState()
    var feedName by remember { mutableStateOf("") }
    var feedUrl by remember { mutableStateOf("") }
    var keyword by remember { mutableStateOf("") }
    var ota by remember(otaUrl) { mutableStateOf(otaUrl) }

    Column(modifier.fillMaxSize()) {
        TopAppBar(title = { Text("Watchlist & Settings") })
        LazyColumn(
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxSize(),
        ) {
            item { SectionTitle("RSS / Atom feeds") }
            items(feeds.size) { i ->
                val f = feeds[i]
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(f.name, style = MaterialTheme.typography.titleSmall)
                        Text(f.url, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    IconButton(onClick = { vm.removeFeed(f) }) { Icon(Icons.Filled.Delete, contentDescription = "Remove feed") }
                }
            }
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(value = feedName, onValueChange = { feedName = it }, label = { Text("Name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = feedUrl, onValueChange = { feedUrl = it }, label = { Text("https:// feed URL") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    Button(onClick = { vm.addFeed(feedName, feedUrl); feedName = ""; feedUrl = "" }, modifier = Modifier.fillMaxWidth()) { Text("Add feed") }
                }
            }

            item { SectionTitle("High-priority stack keywords") }
            item {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    keywords.forEach { k ->
                        InputChip(selected = false, onClick = { vm.removeKeyword(k) }, label = { Text(k) }, trailingIcon = { Text("×") })
                    }
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = keyword, onValueChange = { keyword = it }, label = { Text("Keyword") }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedButton(onClick = { vm.addKeyword(keyword); keyword = "" }) { Text("Add") }
                }
                Text(
                    "Critical alerts fire only for actively exploited / public-PoC items matching one of these (empty = all).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            item { SectionTitle("Sync interval") }
            item {
                Column {
                    IntervalRow("Standard (60 min)", interval == 60) { vm.setInterval(60) }
                    IntervalRow("Patch Tuesday Boost (15 min)", interval == 15) { vm.setInterval(15) }
                }
            }

            item { SectionTitle("Knowledgebase OTA") }
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(value = ota, onValueChange = { ota = it }, label = { Text("Manifest URL (https, SHA-256 verified)") }, modifier = Modifier.fillMaxWidth())
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { vm.setOtaUrl(ota) }, modifier = Modifier.weight(1f)) { Text("Save URL") }
                        Button(onClick = { vm.setOtaUrl(ota); vm.syncKb() }, modifier = Modifier.weight(1f)) { Text("Sync KB now") }
                    }
                }
            }
        }
    }
}

@Composable
private fun IntervalRow(label: String, selected: Boolean, onClick: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        RadioButton(selected = selected, onClick = onClick)
        Text(label)
    }
}
