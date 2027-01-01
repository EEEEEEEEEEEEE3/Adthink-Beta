package com.adthink.vpn.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.adthink.vpn.EngineBridge
import com.adthink.vpn.QueryLogItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LogsScreen() {
    var entries by remember { mutableStateOf<List<QueryLogItem>>(emptyList()) }
    var loaded by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf("all") }

    LaunchedEffect(Unit) {
        while (true) {
            val list = withContext(Dispatchers.IO) { EngineBridge.queryLog(200) }
            entries = list
            loaded = true
            delay(2000)
        }
    }

    val shown = remember(entries, query, filter) {
        val q = query.trim()
        entries.filter { e ->
            val matchFilter = when (filter) {
                "blocked" -> e.blocked || e.result == "blocked"
                "allowed" -> !(e.blocked || e.result == "blocked") && e.result != "error"
                "errors" -> e.result == "error"
                else -> true
            }
            val matchQuery = q.isEmpty() ||
                e.domain.contains(q, ignoreCase = true) ||
                e.detail.contains(q, ignoreCase = true)
            matchFilter && matchQuery
        }
    }

    Column(
        Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp)
            .padding(top = 20.dp)
    ) {
        Row(verticalAlignment = Alignment.Top) {
            ScreenHeader(
                "Query log",
                "Live DNS activity from the Adthink engine",
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = {
                EngineBridge.clearLog()
                entries = emptyList()
            }) {
                Text("Clear", color = AC.Muted)
            }
        }
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            placeholder = { Text("Search domain or server", color = AC.Muted) },
            colors = adFieldColors(),
        )
        Spacer(Modifier.height(8.dp))
        Row(
            Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            listOf("all" to "All", "blocked" to "Blocked", "allowed" to "Allowed", "errors" to "Errors").forEach { (id, label) ->
                FilterChip(
                    selected = filter == id,
                    onClick = { filter = id },
                    label = { Text(label, fontSize = 12.sp) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = AC.Emerald.copy(alpha = 0.18f),
                        selectedLabelColor = AC.Emerald,
                        labelColor = AC.Muted,
                    ),
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        if (entries.isEmpty()) {
            Box(
                Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    if (loaded) "No queries yet.\nConnect and browse to see DNS activity." else "Loading…",
                    color = AC.Muted,
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center,
                    lineHeight = 19.sp,
                )
            }
        } else if (shown.isEmpty()) {
            Box(
                Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    "No matching queries.\nChange the search or filter.",
                    color = AC.Muted,
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center,
                    lineHeight = 19.sp,
                )
            }
        } else {
            LazyColumn(
                Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .padding(bottom = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                itemsIndexed(
                    items = shown,
                    key = { index, e -> "${e.time}-${e.domain}-${e.type}-$index" },
                ) { _, e -> LogRow(e) }
            }
        }
    }
}

@Composable
private fun LogRow(e: QueryLogItem) {
    val label: String
    val color = when {
        e.blocked || e.result == "blocked" -> {
            label = "Blocked"
            AC.Red
        }
        e.result == "error" -> {
            label = "Error"
            AC.Amber
        }
        else -> {
            label = "Allowed"
            AC.Emerald
        }
    }
    val time = remember(e.time) {
        if (e.time <= 0) "" else SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(e.time))
    }
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(AC.Surface)
            .border(1.dp, AC.Stroke, RoundedCornerShape(14.dp))
            .padding(horizontal = 14.dp, vertical = 10.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                e.domain.ifEmpty { "(unknown)" },
                color = AC.Text,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.width(8.dp))
            Pill(e.type.ifEmpty { "?" }, AC.Blue)
        }
        Spacer(Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, color = color, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.weight(1f))
            Text(
                "${e.latencyMs} ms" + if (time.isNotEmpty()) "  ·  $time" else "",
                color = AC.Muted,
                fontSize = 12.sp,
            )
        }
        if (e.detail.isNotBlank()) {
            Spacer(Modifier.height(4.dp))
            Text(
                e.detail,
                color = AC.Muted,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
