package com.adthink.vpn.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.adthink.vpn.AdthinkVpnService
import com.adthink.vpn.AppStore
import com.adthink.vpn.EngineBridge
import kotlinx.coroutines.delay

private data class AdTab(val label: String, val icon: ImageVector)

private val tabs = listOf(
    AdTab("Home", AdIcons.Shield),
    AdTab("DNS", AdIcons.Dns),
    AdTab("Rules", AdIcons.Block),
    AdTab("Logs", AdIcons.History),
    AdTab("Settings", AdIcons.Tune),
)

@Composable
fun AdthinkApp(store: AppStore, onConnect: () -> Unit, onDisconnect: () -> Unit) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var revision by remember { mutableIntStateOf(0) }
    val running by AdthinkVpnService.running.collectAsState()
    val error by EngineBridge.lastError.collectAsState()
    // Heavy work (blocklist files, engine rules) runs on a worker thread.
    val notifyChanged: () -> Unit = {
        revision++
        EngineBridge.applyAsync(store)
    }

    // If the native TUN loop stops on its own, do not keep showing "Protected".
    LaunchedEffect(running) {
        while (running) {
            delay(2000)
            if (running && !EngineBridge.isEngineRunning()) {
                EngineBridge.reportError("The DNS engine stopped unexpectedly. Tap Connect to restart.")
                onDisconnect()
                break
            }
        }
    }

    Scaffold(
        containerColor = AC.Bg,
        contentColor = AC.Text,
        bottomBar = {
            NavigationBar(containerColor = AC.Surface, tonalElevation = 0.dp) {
                tabs.forEachIndexed { index, item ->
                    NavigationBarItem(
                        selected = tab == index,
                        onClick = { tab = index },
                        icon = { Icon(item.icon, contentDescription = item.label) },
                        label = { Text(item.label, fontSize = 11.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = AC.Emerald,
                            selectedTextColor = AC.Emerald,
                            indicatorColor = AC.Emerald.copy(alpha = 0.12f),
                            unselectedIconColor = AC.Muted,
                            unselectedTextColor = AC.Muted,
                        ),
                    )
                }
            }
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .background(AC.Bg)
        ) {
            if (error != null) {
                Row(
                    Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(AC.Red.copy(alpha = 0.14f))
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        error ?: "",
                        color = AC.Red,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        "Dismiss",
                        color = AC.Text,
                        fontSize = 12.sp,
                        modifier = Modifier
                            .padding(start = 10.dp)
                            .clickable { EngineBridge.clearError() },
                    )
                }
            }
            Box(Modifier.weight(1f).fillMaxWidth()) {
                when (tab) {
                    0 -> HomeScreen(
                        store = store,
                        revision = revision,
                        running = running,
                        onConnect = onConnect,
                        onDisconnect = onDisconnect,
                        onOpenDns = { tab = 1 },
                        onOpenRules = { tab = 2 },
                    )
                    1 -> DnsScreen(store = store, revision = revision, onChange = notifyChanged)
                    2 -> RulesScreen(store = store, revision = revision, onChange = notifyChanged)
                    3 -> LogsScreen()
                    4 -> SettingsScreen(store = store, revision = revision, onChange = notifyChanged)
                }
            }
        }
    }
}
