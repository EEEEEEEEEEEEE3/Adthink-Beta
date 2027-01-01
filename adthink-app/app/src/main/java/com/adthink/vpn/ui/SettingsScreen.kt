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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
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
import com.adthink.vpn.EngineBridge
import com.adthink.vpn.QosProfiles

@Composable
fun SettingsScreen(store: AppStore, revision: Int, onChange: () -> Unit) {
    val qos = remember(revision) { store.qos() }
    var timeout by remember(revision) { mutableFloatStateOf(qos.timeoutMs.toFloat()) }
    var cacheEntries by remember(revision) { mutableFloatStateOf(qos.cacheEntries.toFloat()) }
    var minTtl by remember(revision) { mutableFloatStateOf(qos.minTtlSec.toFloat()) }
    var maxTtl by remember(revision) { mutableFloatStateOf(qos.maxTtlSec.toFloat()) }
    var bootstrap by remember(revision) { mutableStateOf(qos.bootstrap) }
    var proxyUrl by remember(revision) { mutableStateOf(qos.proxyUrl) }
    val engineVersion = remember { EngineBridge.version() }
    val proxyStatus by EngineBridge.proxyStatus.collectAsState()

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp)
            .padding(top = 20.dp, bottom = 24.dp)
    ) {
        ScreenHeader(
            "Network, QoS & anti-censorship (beta)",
            "Tune how Adthink talks to your DNS servers. This beta build has experimental QoS, anti-censorship and privacy tools.",
        )

        SectionLabel("QoS profile")
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            QosProfiles.all.forEach { spec ->
                val selected = qos.profile == spec.id
                ACard(onClick = {
                    store.setQos(qos.copy(profile = spec.id, timeoutMs = spec.timeoutMs, preferIpv6 = spec.preferIpv6))
                    onChange()
                }) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(
                            selected = selected,
                            onClick = null,
                            colors = RadioButtonDefaults.colors(selectedColor = AC.Emerald, unselectedColor = AC.Muted),
                        )
                        Spacer(Modifier.width(4.dp))
                        Column(Modifier.weight(1f)) {
                            Text(spec.label, color = AC.Text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Text(spec.desc, color = AC.Muted, fontSize = 12.sp)
                        }
                        Text(
                            "${spec.timeoutMs} ms",
                            color = AC.Muted,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("DNS cache & TTL · beta")
        ACard {
            SwitchRow(
                title = "DNS cache",
                subtitle = "Reuse recent answers. Repeat lookups are faster and use fewer queries.",
                checked = qos.cacheEnabled,
            ) { v ->
                store.setQos(qos.copy(cacheEnabled = v))
                onChange()
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Cache entries",
                        color = AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        "${cacheEntries.toInt()}",
                        color = AC.Emerald,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Text(
                    "How many DNS answers Adthink keeps in memory.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Slider(
                    value = cacheEntries,
                    onValueChange = { cacheEntries = it },
                    onValueChangeFinished = {
                        store.setQos(qos.copy(cacheEntries = cacheEntries.toInt()))
                        onChange()
                    },
                    valueRange = 200f..5000f,
                    steps = 23,
                    enabled = qos.cacheEnabled,
                    colors = SliderDefaults.colors(
                        thumbColor = AC.Emerald,
                        activeTrackColor = AC.Emerald,
                        inactiveTrackColor = AC.Stroke,
                    ),
                )
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Minimum TTL",
                        color = AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        if (minTtl.toInt() == 0) "Server value" else "${minTtl.toInt()} s",
                        color = AC.Emerald,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Text(
                    "Keep answers at least this long. 0 keeps the server value.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Slider(
                    value = minTtl,
                    onValueChange = { minTtl = it },
                    onValueChangeFinished = {
                        store.setQos(qos.copy(minTtlSec = minTtl.toInt()))
                        onChange()
                    },
                    valueRange = 0f..600f,
                    steps = 19,
                    colors = SliderDefaults.colors(
                        thumbColor = AC.Emerald,
                        activeTrackColor = AC.Emerald,
                        inactiveTrackColor = AC.Stroke,
                    ),
                )
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Maximum TTL",
                        color = AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        if (maxTtl.toInt() == 0) "No cap" else "${maxTtl.toInt()} s",
                        color = AC.Emerald,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Text(
                    "Refresh answers after this time at most. 0 means no cap.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Slider(
                    value = maxTtl,
                    onValueChange = { maxTtl = it },
                    onValueChangeFinished = {
                        store.setQos(qos.copy(maxTtlSec = maxTtl.toInt()))
                        onChange()
                    },
                    valueRange = 0f..7200f,
                    steps = 23,
                    colors = SliderDefaults.colors(
                        thumbColor = AC.Emerald,
                        activeTrackColor = AC.Emerald,
                        inactiveTrackColor = AC.Stroke,
                    ),
                )
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            SwitchRow(
                title = "Serve stale answers (experimental)",
                subtitle = "Beta: if every DNS server fails, return an old cached answer (up to 24 hours old, 30 s TTL) instead of an error.",
                checked = qos.staleOnError,
            ) { v ->
                store.setQos(qos.copy(staleOnError = v))
                onChange()
            }
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("Anti-censorship · beta")
        ACard {
            SwitchRow(
                title = "Auto proxy (Orbot / Tor)",
                subtitle = "Look for Orbot or another local proxy (127.0.0.1 ports 9050, 8118, 1080) and send DNS through it. With a proxy on, DoH, DoT and TCP DNS servers work; DoQ, DoH3 and plain UDP are skipped.",
                checked = qos.autoProxy,
            ) { v ->
                store.setQos(qos.copy(autoProxy = v))
                onChange()
            }
            Spacer(Modifier.height(6.dp))
            Text(
                proxyStatus ?: "Proxy status updates when settings change",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
            )
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Text(
                    "Proxy URL (used when auto proxy is off)",
                    color = AC.Text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    "SOCKS5 or HTTP proxy for DNS traffic, for example socks5://127.0.0.1:9050 (Orbot) or http://127.0.0.1:8118. Leave empty for a direct connection.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = proxyUrl,
                    onValueChange = { proxyUrl = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text("socks5://127.0.0.1:9050", color = AC.Muted) },
                    colors = adFieldColors(),
                )
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = {
                        store.setQos(qos.copy(proxyUrl = proxyUrl.trim()))
                        onChange()
                    }) {
                        Text("Apply proxy", color = AC.Emerald, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            SwitchRow(
                title = "Encrypted DNS only (beta)",
                subtitle = "Drop plain udp:// and tcp:// DNS servers to stop DNS leaks and hijacking. Needs a profile with at least one encrypted server.",
                checked = qos.encryptedOnly,
            ) { v ->
                store.setQos(qos.copy(encryptedOnly = v))
                onChange()
            }
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("Tuning")
        ACard {
            SwitchRow(
                title = "Prefer IPv6",
                subtitle = "Ask for IPv6 addresses first when both are available",
                checked = qos.preferIpv6,
            ) { v ->
                store.setQos(qos.copy(preferIpv6 = v))
                onChange()
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            SwitchRow(
                title = "Allow insecure TLS",
                subtitle = "Skip certificate checks for DNS servers (not recommended)",
                checked = qos.insecure,
            ) { v ->
                store.setQos(qos.copy(insecure = v))
                onChange()
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Query timeout",
                        color = AC.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        "${timeout.toInt()} ms",
                        color = AC.Emerald,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Text(
                    "How long Adthink waits for a DNS answer before it tries the next server.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Slider(
                    value = timeout,
                    onValueChange = { timeout = it },
                    onValueChangeFinished = {
                        store.setQos(qos.copy(timeoutMs = timeout.toInt()))
                        onChange()
                    },
                    valueRange = 1000f..15000f,
                    steps = 27,
                    colors = SliderDefaults.colors(
                        thumbColor = AC.Emerald,
                        activeTrackColor = AC.Emerald,
                        inactiveTrackColor = AC.Stroke,
                    ),
                )
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = AC.Stroke)
            Column {
                Text(
                    "Bootstrap DNS servers",
                    color = AC.Text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    "Plain DNS servers (IP addresses) that turn DNS server names into IPs. Comma separated. Leave empty to use 1.1.1.1, 8.8.8.8, 9.9.9.9.",
                    color = AC.Muted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = bootstrap,
                    onValueChange = { bootstrap = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text("1.1.1.1, 8.8.8.8, 9.9.9.9", color = AC.Muted) },
                    colors = adFieldColors(),
                )
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = {
                        store.setQos(qos.copy(bootstrap = bootstrap.trim()))
                        onChange()
                    }) {
                        Text("Apply bootstrap", color = AC.Emerald, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("Low-level settings · beta")
        ACard {
            SwitchRow(
                title = "Post-quantum cryptography",
                subtitle = "Use the hybrid X25519 + ML-KEM-768 (X25519MLKEM768) key exchange for DoH, DoT and DoQ, like AdGuard Android Low-level settings -> DNS protection. On by default. Turn off only if an old network or server fails TLS handshakes.",
                checked = qos.postQuantum,
            ) { v ->
                store.setQos(qos.copy(postQuantum = v))
                onChange()
            }
            Spacer(Modifier.height(6.dp))
            Text(
                "AdGuard calls this Post-quantum cryptography. It protects DNS connections from future quantum computers. It needs a server that supports it; other servers fall back to X25519.",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
            )
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("Engine")
        ACard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "DNS engine",
                    color = AC.Text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                Pill("Beta", AC.Blue)
                Spacer(Modifier.width(6.dp))
                Pill("AdGuard dnsproxy", AC.Emerald)
            }
            Spacer(Modifier.height(6.dp))
            Text(engineVersion, color = AC.Text, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
            Spacer(Modifier.height(8.dp))
            Text(
                "Protocols: DoH (https://), DoH3 (h3://), DoQ (quic://), DoT (tls://), DNSCrypt (sdns://), plain DNS (udp:// / tcp://). Ports are optional; Adthink uses each protocol's default.",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
            Spacer(Modifier.height(8.dp))
            Text(
                "Mode: DNS-only VPN. Only DNS goes through the local tunnel; other device traffic is not routed through Adthink. The tunnel handles IPv4 UDP DNS.",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
        }
        Spacer(Modifier.height(20.dp))

        SectionLabel("About")
        ACard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Adthink 1.1.0-beta3", color = AC.Text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.width(8.dp))
                Pill("Beta", AC.Blue)
            }
            Spacer(Modifier.height(6.dp))
            Text(
                "This is the Adthink beta. It adds experimental QoS (round-robin DNS pools, stale-answer fallback), anti-censorship settings (Orbot auto proxy, manual SOCKS5/HTTP proxy, encrypted-DNS-only), a Low-level settings section with a Post-quantum cryptography option (X25519MLKEM768), custom blocked domains, top domains stats, log search and filter, and smaller per-CPU APKs. It includes the 1.0.3 fixes: VPN service excludes its own engine, follows the active network, lockdown is off, and TCP fallback retries DoH, DoT and TCP DNS when the pool fails. It also has storage/RAM optimizations: hashed block rules, a small custom icon set, and a shrunk release build. Its DNS protocol engine is AdGuard dnsproxy (MIT license), built as a native Go library.",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
        }
    }
}
