package com.adthink.vpn.ui

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.adthink.vpn.AppStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun RulesScreen(store: AppStore, revision: Int, onChange: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val rulesOn = remember(revision) { store.rulesEnabled() }
    val lists = remember(revision) { store.blocklists() }
    val allow = remember(revision) { store.allowDomains() }
    val totalRules = remember(revision) { store.activeRuleCount() }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }
    var newAllow by remember { mutableStateOf("") }
    var newBlock by remember { mutableStateOf("") }
    val customBlocked = remember(revision) { store.blockDomains() }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            busy = true
            note = null
            var problem = "Could not read that file. Pick a plain text hosts file or domain list."
            val added = withContext(Dispatchers.IO) {
                runCatching {
                    val name = queryDisplayName(context, uri) ?: "Blocklist"
                    val text = readTextCapped(context, uri, 10 * 1024 * 1024)
                    when {
                        text == null -> {
                            problem = "That file is larger than 10 MB and was not imported."
                            null
                        }
                        text.isBlank() -> {
                            problem = "That file is empty."
                            null
                        }
                        else -> store.addBlocklist(name, text)
                    }
                }.getOrNull()
            }
            busy = false
            if (added != null) {
                note = "Imported ${added.name} with ${added.count} rules"
                onChange()
            } else {
                note = problem
            }
        }
    }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp)
            .padding(top = 20.dp, bottom = 24.dp)
    ) {
        ScreenHeader(
            "Blocklists & rules",
            "Upload hosts files or domain lists. A blocked domain also blocks all its subdomains. Add custom blocked domains or allowlist entries. Allowlist entries always win.",
        )

        ACard {
            SwitchRow(
                title = "Block ads, trackers & more",
                subtitle = if (rulesOn) "$totalRules rules active" else "Filtering is off",
                checked = rulesOn,
            ) { enabled ->
                store.setRulesEnabled(enabled)
                onChange()
            }
        }
        Spacer(Modifier.height(16.dp))

        SectionLabel("Blocklist files")
        if (lists.isEmpty()) {
            Text(
                "No blocklist files yet. Import a hosts file (like StevenBlack) or a plain list of domains.",
                color = AC.Muted,
                fontSize = 12.sp,
                lineHeight = 17.sp,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
            )
            Spacer(Modifier.height(10.dp))
        }
        lists.forEach { b ->
            ACard(modifier = Modifier.padding(bottom = 8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(b.name, color = AC.Text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            "${b.count} rules" + if (b.enabled) " · enabled" else " · off",
                            color = AC.Muted,
                            fontSize = 12.sp,
                        )
                    }
                    Switch(
                        checked = b.enabled,
                        onCheckedChange = { enabled ->
                            store.setBlocklistEnabled(b.id, enabled)
                            onChange()
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = AC.Ink,
                            checkedTrackColor = AC.Emerald,
                            uncheckedThumbColor = AC.Muted,
                            uncheckedTrackColor = AC.Surface2,
                            uncheckedBorderColor = AC.Stroke,
                        ),
                    )
                    IconButton(onClick = {
                        store.deleteBlocklist(b.id)
                        onChange()
                    }) {
                        Icon(AdIcons.Delete, contentDescription = "Delete ${b.name}", tint = AC.Muted)
                    }
                }
            }
        }

        Button(
            onClick = { if (!busy) picker.launch(arrayOf("*/*")) },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = AC.Emerald, contentColor = AC.Ink),
        ) {
            if (busy) {
                CircularProgressIndicator(modifier = Modifier.size(18.dp), color = AC.Ink, strokeWidth = 2.dp)
                Spacer(Modifier.width(8.dp))
                Text("Importing…", fontWeight = FontWeight.SemiBold)
            } else {
                Icon(AdIcons.Add, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Import blocklist file", fontWeight = FontWeight.SemiBold)
            }
        }
        if (note != null) {
            Spacer(Modifier.height(8.dp))
            Text(
                note ?: "",
                color = if ((note ?: "").startsWith("Imported")) AC.Emerald else AC.Red,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
        }
        Spacer(Modifier.height(22.dp))

        SectionLabel("Allowlist")
        Text(
            "Allowed domains are never blocked, even when a blocklist matches them.",
            color = AC.Muted,
            fontSize = 12.sp,
            lineHeight = 17.sp,
            modifier = Modifier.padding(start = 4.dp, end = 4.dp, bottom = 10.dp),
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = newAllow,
                onValueChange = { newAllow = it },
                modifier = Modifier.weight(1f),
                singleLine = true,
                placeholder = { Text("example.com", color = AC.Muted) },
                colors = adFieldColors(),
            )
            Spacer(Modifier.width(8.dp))
            Button(
                onClick = {
                    if (store.addAllowDomain(newAllow)) {
                        newAllow = ""
                        onChange()
                    }
                },
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = AC.Emerald, contentColor = AC.Ink),
            ) {
                Text("Add", fontWeight = FontWeight.SemiBold)
            }
        }
        Spacer(Modifier.height(10.dp))
        allow.forEach { d ->
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(vertical = 3.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(AC.Surface)
                    .padding(start = 14.dp, end = 2.dp, top = 2.dp, bottom = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    d,
                    modifier = Modifier.weight(1f),
                    color = AC.Text,
                    fontSize = 13.sp,
                    fontFamily = FontFamily.Monospace,
                )
                IconButton(onClick = {
                    store.removeAllowDomain(d)
                    onChange()
                }) {
                    Icon(AdIcons.Close, contentDescription = "Remove $d", tint = AC.Muted)
                }
            }
        }
        Spacer(Modifier.height(22.dp))

        SectionLabel("Custom blocked domains")
        Text(
            "Domains you add here are blocked, together with their subdomains. They follow the \"Block ads, trackers & more\" switch. Allowlist entries still win.",
            color = AC.Muted,
            fontSize = 12.sp,
            lineHeight = 17.sp,
            modifier = Modifier.padding(start = 4.dp, end = 4.dp, bottom = 10.dp),
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = newBlock,
                onValueChange = { newBlock = it },
                modifier = Modifier.weight(1f),
                singleLine = true,
                placeholder = { Text("ads.example.com", color = AC.Muted) },
                colors = adFieldColors(),
            )
            Spacer(Modifier.width(8.dp))
            Button(
                onClick = {
                    if (store.addBlockDomain(newBlock)) {
                        newBlock = ""
                        onChange()
                    }
                },
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = AC.Emerald, contentColor = AC.Ink),
            ) {
                Text("Add", fontWeight = FontWeight.SemiBold)
            }
        }
        Spacer(Modifier.height(10.dp))
        customBlocked.forEach { d ->
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(vertical = 3.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(AC.Surface)
                    .padding(start = 14.dp, end = 2.dp, top = 2.dp, bottom = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    d,
                    modifier = Modifier.weight(1f),
                    color = AC.Text,
                    fontSize = 13.sp,
                    fontFamily = FontFamily.Monospace,
                )
                IconButton(onClick = {
                    store.removeBlockDomain(d)
                    onChange()
                }) {
                    Icon(AdIcons.Close, contentDescription = "Remove $d", tint = AC.Muted)
                }
            }
        }
    }
}

private fun queryDisplayName(context: Context, uri: Uri): String? {
    var name: String? = null
    runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) name = c.getString(idx)
            }
        }
    }
    return name ?: uri.lastPathSegment?.substringAfterLast('/')
}

/** Reads the file as UTF-8. Returns null when the file is unreadable or larger than maxChars. */
private fun readTextCapped(context: Context, uri: Uri, maxChars: Int): String? {
    val sb = StringBuilder()
    context.contentResolver.openInputStream(uri)?.use { input ->
        input.bufferedReader(Charsets.UTF_8).use { reader ->
            val buf = CharArray(8192)
            var total = 0
            while (true) {
                val n = reader.read(buf)
                if (n < 0) break
                if (total + n > maxChars) return null
                sb.append(buf, 0, n)
                total += n
            }
        }
    } ?: return null
    return sb.toString()
}
