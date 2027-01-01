package com.adthink.vpn

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

data class DnsProfile(
    val id: String,
    val name: String,
    val urls: List<String>,
    val mode: String,
    val preset: Boolean = false,
)

data class QosSettings(
    val profile: String = "balanced",
    val timeoutMs: Int = 5000,
    val preferIpv6: Boolean = false,
    val insecure: Boolean = false,
    val cacheEnabled: Boolean = true,
    val cacheEntries: Int = 2000,
    val minTtlSec: Int = 0,
    val maxTtlSec: Int = 0,
    val bootstrap: String = "1.1.1.1, 8.8.8.8, 9.9.9.9",
    val staleOnError: Boolean = false,
    val autoProxy: Boolean = false,
    val proxyUrl: String = "",
    val encryptedOnly: Boolean = false,
    val postQuantum: Boolean = true,
)

data class BlocklistInfo(
    val id: String,
    val name: String,
    val enabled: Boolean,
    val count: Int,
    val file: String,
)

object QosProfiles {
    data class Spec(
        val id: String,
        val label: String,
        val desc: String,
        val timeoutMs: Int,
        val preferIpv6: Boolean,
    )

    val all = listOf(
        Spec("balanced", "Balanced", "Good speed and reliability for every day", 5000, false),
        Spec("gaming", "Gaming", "Fast answers with a shorter timeout", 2500, false),
        Spec("streaming", "Streaming", "More patience on slow networks", 8000, false),
        Spec("battery", "Battery saving", "Fewer retries to save power", 10000, false),
    )
}

class AppStore(context: Context) {
    private val ctx = context.applicationContext
    private val prefs: SharedPreferences = ctx.getSharedPreferences("adthink_prefs", Context.MODE_PRIVATE)

    companion object {
        const val DEFAULT_ID = "preset_adguard"
        val PRESETS: List<DnsProfile> = listOf(
            // QUIC + H3 first, with DoH as a TCP fallback for networks that block UDP.
            DnsProfile(
                "preset_adguard", "AdGuard DNS",
                listOf(
                    "quic://dns.adguard-dns.com",
                    "h3://dns.adguard-dns.com/dns-query",
                    "https://dns.adguard-dns.com/dns-query",
                ),
                "fastest", true,
            ),
            DnsProfile(
                "preset_adguard_family", "AdGuard DNS Family",
                listOf(
                    "quic://family.adguard-dns.com",
                    "h3://family.adguard-dns.com/dns-query",
                    "https://family.adguard-dns.com/dns-query",
                ),
                "fastest", true,
            ),
            DnsProfile(
                "preset_cloudflare", "Cloudflare 1.1.1.1",
                listOf("https://cloudflare-dns.com/dns-query", "tls://cloudflare-dns.com"),
                "fastest", true,
            ),
            DnsProfile(
                "preset_quad9", "Quad9",
                listOf("https://dns.quad9.net/dns-query", "tls://dns.quad9.net"),
                "fastest", true,
            ),
            DnsProfile(
                "preset_google", "Google Public DNS",
                listOf("https://dns.google/dns-query", "tls://dns.google"),
                "fastest", true,
            ),
        )
    }

    // ---- DNS profiles ----

    private fun customProfiles(): List<DnsProfile> {
        val out = mutableListOf<DnsProfile>()
        val raw = prefs.getString("custom_profiles", "[]") ?: "[]"
        runCatching {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val urls = mutableListOf<String>()
                val ua = o.optJSONArray("urls") ?: JSONArray()
                for (j in 0 until ua.length()) {
                    val u = ua.optString(j, "").trim()
                    if (u.isNotEmpty()) urls.add(u)
                }
                if (urls.isEmpty()) continue
                out.add(
                    DnsProfile(
                        id = o.optString("id", "custom_$i"),
                        name = o.optString("name", "Custom DNS"),
                        urls = urls,
                        mode = normalizePoolMode(o.optString("mode", "fastest")),
                        preset = false,
                    )
                )
            }
        }
        return out
    }

    private fun saveCustom(list: List<DnsProfile>) {
        val arr = JSONArray()
        for (p in list) {
            val o = JSONObject()
            o.put("id", p.id)
            o.put("name", p.name)
            o.put("mode", p.mode)
            o.put("urls", JSONArray(p.urls))
            arr.put(o)
        }
        prefs.edit().putString("custom_profiles", arr.toString()).apply()
    }

    fun profiles(): List<DnsProfile> = PRESETS + customProfiles()

    fun selectedProfile(): DnsProfile {
        val id = prefs.getString("selected_profile_id", DEFAULT_ID) ?: DEFAULT_ID
        return profiles().firstOrNull { it.id == id } ?: profiles().first()
    }

    fun selectProfile(id: String) {
        prefs.edit().putString("selected_profile_id", id).apply()
    }

    fun addCustomProfile(name: String, urls: List<String>, mode: String): DnsProfile {
        val clean = urls.map { it.trim() }.filter { it.isNotEmpty() }
        val p = DnsProfile(
            id = "custom_" + System.currentTimeMillis(),
            name = name.trim().ifEmpty { "Custom DNS" },
            urls = clean,
            mode = normalizePoolMode(mode),
            preset = false,
        )
        saveCustom(customProfiles() + p)
        return p
    }

    fun deleteCustomProfile(id: String) {
        saveCustom(customProfiles().filterNot { it.id == id })
        if (prefs.getString("selected_profile_id", DEFAULT_ID) == id) selectProfile(DEFAULT_ID)
    }

    /** Beta pool modes: fastest (race), failover (in order), roundrobin (spread load). */
    private fun normalizePoolMode(raw: String): String {
        val m = raw.trim().lowercase()
        return if (m == "failover" || m == "roundrobin") m else "fastest"
    }

    // ---- QoS / tuning ----

    fun qos(): QosSettings = QosSettings(
        profile = prefs.getString("qos_profile", "balanced") ?: "balanced",
        timeoutMs = prefs.getInt("timeout_ms", 5000),
        preferIpv6 = prefs.getBoolean("prefer_ipv6", false),
        insecure = prefs.getBoolean("insecure", false),
        cacheEnabled = prefs.getBoolean("cache_enabled", true),
        cacheEntries = prefs.getInt("cache_entries", 2000),
        minTtlSec = prefs.getInt("min_ttl_sec", 0),
        maxTtlSec = prefs.getInt("max_ttl_sec", 0),
        bootstrap = prefs.getString("bootstrap_servers", "1.1.1.1, 8.8.8.8, 9.9.9.9")
            ?: "1.1.1.1, 8.8.8.8, 9.9.9.9",
        staleOnError = prefs.getBoolean("stale_on_error", false),
        autoProxy = prefs.getBoolean("auto_proxy", false),
        proxyUrl = prefs.getString("proxy_url", "") ?: "",
        encryptedOnly = prefs.getBoolean("encrypted_only", false),
        postQuantum = prefs.getBoolean("post_quantum", true),
    )

    fun setQos(q: QosSettings) {
        prefs.edit()
            .putString("qos_profile", q.profile)
            .putInt("timeout_ms", q.timeoutMs)
            .putBoolean("prefer_ipv6", q.preferIpv6)
            .putBoolean("insecure", q.insecure)
            .putBoolean("cache_enabled", q.cacheEnabled)
            .putInt("cache_entries", q.cacheEntries)
            .putInt("min_ttl_sec", q.minTtlSec)
            .putInt("max_ttl_sec", q.maxTtlSec)
            .putString("bootstrap_servers", q.bootstrap)
            .putBoolean("stale_on_error", q.staleOnError)
            .putBoolean("auto_proxy", q.autoProxy)
            .putString("proxy_url", q.proxyUrl)
            .putBoolean("encrypted_only", q.encryptedOnly)
            .putBoolean("post_quantum", q.postQuantum)
            .apply()
    }

    // ---- Allowlist ----

    fun allowDomains(): List<String> {
        val out = mutableListOf<String>()
        runCatching {
            val arr = JSONArray(prefs.getString("allow_domains", "[]") ?: "[]")
            for (i in 0 until arr.length()) {
                val d = arr.optString(i, "").trim()
                if (d.isNotEmpty()) out.add(d)
            }
        }
        return out
    }

    fun addAllowDomain(raw: String): Boolean {
        val d = normalizeDomain(raw) ?: return false
        val list = allowDomains().toMutableList()
        if (list.contains(d)) return false
        list.add(d)
        prefs.edit().putString("allow_domains", JSONArray(list).toString()).apply()
        return true
    }

    fun removeAllowDomain(domain: String) {
        val list = allowDomains().filterNot { it == domain }
        prefs.edit().putString("allow_domains", JSONArray(list).toString()).apply()
    }

    // ---- Custom blocked domains ----

    fun blockDomains(): List<String> {
        val out = mutableListOf<String>()
        runCatching {
            val arr = JSONArray(prefs.getString("block_domains", "[]") ?: "[]")
            for (i in 0 until arr.length()) {
                val d = arr.optString(i, "").trim()
                if (d.isNotEmpty()) out.add(d)
            }
        }
        return out
    }

    fun addBlockDomain(raw: String): Boolean {
        val d = normalizeDomain(raw) ?: return false
        val list = blockDomains().toMutableList()
        if (list.contains(d)) return false
        list.add(d)
        prefs.edit().putString("block_domains", JSONArray(list).toString()).apply()
        return true
    }

    fun removeBlockDomain(domain: String) {
        val list = blockDomains().filterNot { it == domain }
        prefs.edit().putString("block_domains", JSONArray(list).toString()).apply()
    }

    // ---- Blocklists ----

    fun rulesEnabled(): Boolean = prefs.getBoolean("rules_enabled", true)

    fun setRulesEnabled(enabled: Boolean) {
        prefs.edit().putBoolean("rules_enabled", enabled).apply()
    }

    fun blocklists(): List<BlocklistInfo> {
        val out = mutableListOf<BlocklistInfo>()
        runCatching {
            val arr = JSONArray(prefs.getString("blocklists", "[]") ?: "[]")
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val file = o.optString("file", "")
                if (file.isEmpty()) continue
                out.add(
                    BlocklistInfo(
                        id = o.optString("id", "bl_$i"),
                        name = o.optString("name", "Blocklist"),
                        enabled = o.optBoolean("enabled", true),
                        count = o.optInt("count", 0),
                        file = file,
                    )
                )
            }
        }
        return out
    }

    private fun saveBlocklists(list: List<BlocklistInfo>) {
        val arr = JSONArray()
        for (b in list) {
            val o = JSONObject()
            o.put("id", b.id)
            o.put("name", b.name)
            o.put("enabled", b.enabled)
            o.put("count", b.count)
            o.put("file", b.file)
            arr.put(o)
        }
        prefs.edit().putString("blocklists", arr.toString()).apply()
    }

    fun addBlocklist(name: String, content: String): BlocklistInfo? = runCatching {
        val dir = File(ctx.filesDir, "blocklists").apply { mkdirs() }
        val id = "bl_" + System.currentTimeMillis()
        val fileName = "$id.txt"
        File(dir, fileName).writeText(content)
        val info = BlocklistInfo(
            id = id,
            name = name.trim().ifEmpty { "Blocklist" },
            enabled = true,
            count = countRules(content),
            file = fileName,
        )
        saveBlocklists(blocklists() + info)
        info
    }.getOrNull()

    fun setBlocklistEnabled(id: String, enabled: Boolean) {
        saveBlocklists(blocklists().map { if (it.id == id) it.copy(enabled = enabled) else it })
    }

    fun deleteBlocklist(id: String) {
        val target = blocklists().firstOrNull { it.id == id }
        if (target != null) {
            runCatching { File(File(ctx.filesDir, "blocklists"), target.file).delete() }
        }
        saveBlocklists(blocklists().filterNot { it.id == id })
    }

    fun composeBlockRules(): String {
        if (!rulesEnabled()) return ""
        val dir = File(ctx.filesDir, "blocklists")
        val sb = StringBuilder()
        for (b in blocklists()) {
            if (!b.enabled) continue
            runCatching {
                val f = File(dir, b.file)
                if (f.exists()) sb.append(f.readText()).append('\n')
            }
        }
        for (d in blockDomains()) sb.append(d).append('\n')
        return sb.toString()
    }

    fun composeAllowRules(): String = allowDomains().joinToString("\n")

    fun activeRuleCount(): Int =
        if (!rulesEnabled()) 0
        else blocklists().filter { it.enabled }.sumOf { it.count } + blockDomains().size

    fun activeListCount(): Int =
        if (!rulesEnabled()) 0 else blocklists().count { it.enabled }

    private fun countRules(content: String): Int = content.lineSequence().count { line ->
        val t = line.trim()
        t.isNotEmpty() && !t.startsWith("#") && !t.startsWith("!")
    }

    private fun normalizeDomain(raw: String): String? {
        var d = raw.trim().lowercase()
        if (d.startsWith("http://")) d = d.removePrefix("http://")
        if (d.startsWith("https://")) d = d.removePrefix("https://")
        d = d.substringBefore('/').trimEnd('.')
        if (d.startsWith("*.")) d = d.removePrefix("*.")
        if (d.startsWith(".")) d = d.removePrefix(".")
        if (d.isEmpty() || d.length > 253 || !d.contains('.')) return null
        if (d.any { !(it.isLetterOrDigit() || it == '.' || it == '-' || it == '_') }) return null
        return d
    }
}
