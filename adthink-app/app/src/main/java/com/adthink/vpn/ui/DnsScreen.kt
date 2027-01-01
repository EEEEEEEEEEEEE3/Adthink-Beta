package com.adthink.vpn.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.adthink.vpn.AppStore
import com.adthink.vpn.DnsProfile

@Composable
fun DnsScreen(store: AppStore, revision: Int, onChange: () -> Unit) {
    val profiles = remember(revision) { store.profiles() }
    val selected = remember(revision) { store.selectedProfile() }
    var showAdd by remember { mutableStateOf(false) }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp)
            .padding(top = 20.dp, bottom = 24.dp)
    ) {
        ScreenHeader(
            "DNS servers & pools",
            "Ports are optional. Adthink uses each protocol's default: 443 for DoH/DoH3, 853 for DoQ/DoT, 53 for plain DNS.",
        )

        profiles.forEach { p ->
            key(p.id) {
                ACard(
                    modifier = Modifier.padding(bottom = 10.dp),
                    onClick = {
                        if (p.id != selected.id) {
                            store.selectProfile(p.id)
                            onChange()
                        }
                    },
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(
                            selected = p.id == selected.id,
                            onClick = {
                                if (p.id != selected.id) {
                                    store.selectProfile(p.id)
                                    onChange()
                                }
                            },
                            colors = RadioButtonDefaults.colors(selectedColor = AC.Emerald, unselectedColor = AC.Muted),
                        )
                        Column(Modifier.weight(1f)) {
                            Text(p.name, color = AC.Text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                p.urls.joinToString("\n"),
                                color = AC.Muted,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                lineHeight = 16.sp,
                            )
                            Spacer(Modifier.height(8.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Pill(if (p.urls.size > 1) "Pool · ${p.urls.size}" else "Single", AC.Emerald)
                                Spacer(Modifier.width(6.dp))
                                Pill(poolModeLabel(p.mode), AC.Blue)
                                if (p.preset) {
                                    Spacer(Modifier.width(6.dp))
                                    Pill("Preset", AC.Muted)
                                }
                            }
                        }
                        if (!p.preset) {
                            IconButton(onClick = {
                                store.deleteCustomProfile(p.id)
                                onChange()
                            }) {
                                Icon(AdIcons.Delete, contentDescription = "Delete ${p.name}", tint = AC.Muted)
                            }
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(6.dp))
        Button(
            onClick = { showAdd = true },
            modifier = Modifier.fillMaxWidth(),
            shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = AC.Emerald, contentColor = AC.Ink),
        ) {
            Icon(AdIcons.Add, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("Add DNS profile or pool", fontWeight = FontWeight.SemiBold)
        }
        Spacer(Modifier.height(10.dp))
        Text(
            "Supported: https:// (DoH), h3:// (DoH3), quic:// (DoQ), tls:// (DoT), sdns:// (DNSCrypt), udp:// or tcp:// (plain DNS). Add two or more servers to race or fail over between them (DNS pool).",
            color = AC.Muted,
            fontSize = 11.sp,
            lineHeight = 16.sp,
        )
    }

    if (showAdd) {
        AddProfileDialog(
            onDismiss = { showAdd = false },
            onAdd = { name, urls, mode ->
                val created: DnsProfile = store.addCustomProfile(name, urls, mode)
                store.selectProfile(created.id)
                showAdd = false
                onChange()
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AddProfileDialog(
    onDismiss: () -> Unit,
    onAdd: (String, List<String>, String) -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var urls by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf("fastest") }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = AC.Surface,
        title = { Text("Add DNS profile", color = AC.Text, fontWeight = FontWeight.SemiBold) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Name") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    colors = adFieldColors(),
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = urls,
                    onValueChange = {
                        urls = it
                        error = null
                    },
                    label = { Text("Server URLs") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 3,
                    maxLines = 6,
                    colors = adFieldColors(),
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    "One per line or comma separated. No ports needed: https://, h3://, quic://, tls://, sdns://, udp://. Two or more servers make a DNS pool.",
                    color = AC.Muted,
                    fontSize = 11.sp,
                    lineHeight = 15.sp,
                )
                Spacer(Modifier.height(12.dp))
                Text("Pool mode", color = AC.Muted, fontSize = 12.sp)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("fastest" to "Fastest", "failover" to "Failover", "roundrobin" to "Round robin").forEach { (id, label) ->
                        FilterChip(
                            selected = mode == id,
                            onClick = { mode = id },
                            label = { Text(label, fontSize = 12.sp) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = AC.Emerald.copy(alpha = 0.18f),
                                selectedLabelColor = AC.Emerald,
                                labelColor = AC.Muted,
                            ),
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    "Fastest races all servers. Failover tries them in order. Round robin spreads queries over the pool, then fails over (beta).",
                    color = AC.Muted,
                    fontSize = 11.sp,
                    lineHeight = 15.sp,
                )
                if (error != null) {
                    Spacer(Modifier.height(8.dp))
                    Text(error ?: "", color = AC.Red, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val list = urls.split('\n', ',').map { it.trim() }.filter { it.isNotEmpty() }
                if (list.isEmpty()) {
                    error = "Enter at least one DNS server URL"
                    return@TextButton
                }
                if (list.any { it.any(Char::isWhitespace) }) {
                    error = "Each URL must not contain spaces"
                    return@TextButton
                }
                val bad = list.firstOrNull { !isValidUpstreamUrl(it) }
                if (bad != null) {
                    error = "Unsupported or invalid server URL: $bad"
                    return@TextButton
                }
                onAdd(name, list, mode)
            }) {
                Text("Add", color = AC.Emerald, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = AC.Muted)
            }
        },
    )
}

private val upstreamSchemes = setOf(
    "https", "http", "h3", "doh3", "quic", "doq", "tls", "dot", "udp", "tcp", "sdns"
)

/** Bare host names are valid (plain DNS); with a scheme it must be one the engine supports. */
private fun isValidUpstreamUrl(raw: String): Boolean {
    val s = raw.trim()
    if (s.isEmpty() || s.any(Char::isWhitespace)) return false
    val idx = s.indexOf("://")
    if (idx < 0) return !s.startsWith(":") && !s.startsWith("/")
    val scheme = s.substring(0, idx).lowercase()
    if (scheme !in upstreamSchemes) return false
    val rest = s.substring(idx + 3)
    return rest.isNotBlank() && !rest.startsWith("/")
}
