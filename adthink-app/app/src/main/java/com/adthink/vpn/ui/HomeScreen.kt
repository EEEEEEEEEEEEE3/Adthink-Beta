package com.adthink.vpn.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.adthink.vpn.AppStore
import com.adthink.vpn.EngineBridge
import com.adthink.vpn.EngineStats
import com.adthink.vpn.QueryLogItem
import com.adthink.vpn.R
import kotlinx.coroutines.delay
import java.util.Locale

@Composable
fun HomeScreen(
    store: AppStore,
    revision: Int,
    running: Boolean,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenDns: () -> Unit,
    onOpenRules: () -> Unit,
) {
    val profile = remember(revision) { store.selectedProfile() }
    val qos = remember(revision) { store.qos() }
    val storedRuleCount = remember(revision) { store.activeRuleCount() }
    val engineRuleCount by EngineBridge.blockRuleCount.collectAsState()
    val ruleCount = engineRuleCount ?: storedRuleCount
    val listCount = remember(revision) { store.activeListCount() }
    var stats by remember { mutableStateOf(EngineStats()) }
    var log by remember { mutableStateOf<List<QueryLogItem>>(emptyList()) }

    LaunchedEffect(running, revision) {
        while (true) {
            stats = EngineBridge.stats()
            log = EngineBridge.queryLog(200)
            delay(1500)
        }
    }

    val topQueries = remember(log) {
        log.mapNotNull { it.domain.trim().lowercase().takeIf { d -> d.isNotEmpty() } }
            .groupingBy { it }.eachCount().entries.sortedByDescending { it.value }.take(3)
    }
    val topBlocked = remember(log) {
        log.filter { it.blocked || it.result == "blocked" }
            .mapNotNull { it.domain.trim().lowercase().takeIf { d -> d.isNotEmpty() } }
            .groupingBy { it }.eachCount().entries.sortedByDescending { it.value }.take(3)
    }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp)
            .padding(top = 20.dp, bottom = 24.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(Brush.linearGradient(listOf(AC.Emerald, AC.Blue))),
                contentAlignment = Alignment.Center,
            ) {
                Icon(AdIcons.Bolt, contentDescription = null, tint = Color(0xFF06251C), modifier = Modifier.size(28.dp))
            }
            Spacer(Modifier.width(12.dp))
            Column {
                Text(
                    "Adthink",
                    color = AC.Text,
                    fontSize = 26.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-0.5).sp,
                )
                Text("DNS VPN · blocker · power tools", color = AC.Muted, fontSize = 12.sp)
            }
        }
        Spacer(Modifier.height(24.dp))

        Column(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(28.dp))
                .background(
                    Brush.verticalGradient(
                        listOf(if (running) Color(0xFF0F2E28) else AC.Surface, AC.Surface)
                    )
                )
                .border(1.dp, if (running) AC.Emerald.copy(alpha = 0.45f) else AC.Stroke, RoundedCornerShape(28.dp))
                .padding(vertical = 26.dp, horizontal = 18.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(
                Modifier
                    .size(132.dp)
                    .clip(CircleShape)
                    .background(if (running) AC.Emerald.copy(alpha = 0.14f) else AC.Surface2)
                    .border(2.dp, if (running) AC.Emerald else AC.Stroke, CircleShape)
                    .clickable { if (running) onDisconnect() else onConnect() },
                contentAlignment = Alignment.Center,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(
                        if (running) AdIcons.Shield else AdIcons.Bolt,
                        contentDescription = null,
                        tint = if (running) AC.Emerald else AC.Muted,
                        modifier = Modifier.size(44.dp),
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        if (running) "Protected" else "Connect",
                        color = if (running) AC.Emerald else AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
            Spacer(Modifier.height(16.dp))
            Text(
                if (running) "Your DNS is filtered by Adthink" else "Tap to turn on DNS protection",
                color = if (running) AC.Emerald else AC.Muted,
                fontSize = 13.sp,
            )
            Spacer(Modifier.height(14.dp))
            if (running) {
                OutlinedButton(
                    onClick = onDisconnect,
                    shape = RoundedCornerShape(50),
                    border = BorderStroke(1.dp, AC.Stroke),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = AC.Text),
                ) {
                    Text("Disconnect")
                }
            } else {
                Button(
                    onClick = onConnect,
                    shape = RoundedCornerShape(50),
                    colors = ButtonDefaults.buttonColors(containerColor = AC.Emerald, contentColor = AC.Ink),
                ) {
                    Text("Connect Adthink", fontWeight = FontWeight.SemiBold)
                }
            }
        }
        Spacer(Modifier.height(16.dp))

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile("Queries", stats.total.toString(), Modifier.weight(1f))
            StatTile("Blocked", stats.blocked.toString(), Modifier.weight(1f), AC.Red)
            StatTile("Avg ms", String.format(Locale.US, "%.0f", stats.avgMs), Modifier.weight(1f), AC.Emerald)
        }
        Spacer(Modifier.height(8.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Pill("Cache hits ${stats.cacheHits}", AC.Blue)
            if (stats.staleHits > 0) Pill("Stale served ${stats.staleHits}", AC.Emerald)
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("Insights")
        ACard {
            if (stats.total == 0L && log.isEmpty()) {
                Text("Queries will appear here after you connect.", color = AC.Muted, fontSize = 12.sp)
            } else {
                val blockedPct = if (stats.total > 0) stats.blocked * 100.0 / stats.total else 0.0
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Blocked share",
                        color = AC.Text,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    Pill(String.format(Locale.US, "%.1f%%", blockedPct), AC.Red)
                }
                Spacer(Modifier.height(12.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            "TOP QUERIES",
                            color = AC.Muted,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 1.sp,
                        )
                        Spacer(Modifier.height(6.dp))
                        if (topQueries.isEmpty()) Text("—", color = AC.Muted, fontSize = 12.sp)
                        topQueries.forEach { (d, c) -> InsightRow(d, c) }
                    }
                    Column(Modifier.weight(1f)) {
                        Text(
                            "TOP BLOCKED",
                            color = AC.Muted,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 1.sp,
                        )
                        Spacer(Modifier.height(6.dp))
                        if (topBlocked.isEmpty()) Text("—", color = AC.Muted, fontSize = 12.sp)
                        topBlocked.forEach { (d, c) -> InsightRow(d, c) }
                    }
                }
                Spacer(Modifier.height(10.dp))
                Text("Based on the last 200 queries", color = AC.Muted, fontSize = 11.sp)
            }
        }
        Spacer(Modifier.height(16.dp))

        SectionLabel("Active DNS")
        ACard(onClick = onOpenDns) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(profile.name, color = AC.Text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        profile.urls.joinToString("\n"),
                        color = AC.Muted,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        lineHeight = 16.sp,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Pill(poolModeLabel(profile.mode), AC.Blue)
            }
            Spacer(Modifier.height(10.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Pill(
                    if (profile.urls.size > 1) "Pool · ${profile.urls.size} servers" else "Single server",
                    AC.Emerald,
                )
                if (qos.preferIpv6) {
                    Spacer(Modifier.width(8.dp))
                    Pill("IPv6 preferred", AC.Blue)
                }
            }
        }
        Spacer(Modifier.height(16.dp))

        SectionLabel("Blocklists")
        ACard(onClick = onOpenRules) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    painterResource(R.drawable.ic_stat_adthink),
                    contentDescription = null,
                    tint = AC.Emerald,
                    modifier = Modifier.size(22.dp),
                )
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        if (ruleCount > 0) "$ruleCount rules active" else "No blocklist rules loaded",
                        color = AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        if (listCount > 0) "$listCount blocklist file(s) enabled" else "Import a hosts file or domain list",
                        color = AC.Muted,
                        fontSize = 12.sp,
                    )
                }
                Text("Manage", color = AC.Emerald, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun InsightRow(domain: String, count: Int) {
    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(
            domain,
            color = AC.Text,
            fontSize = 12.sp,
            fontFamily = FontFamily.Monospace,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(6.dp))
        Text(count.toString(), color = AC.Muted, fontSize = 11.sp)
    }
}
