package com.adthink.vpn

import com.adthink.engine.Engine
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors

data class EngineStats(
    val total: Long = 0,
    val blocked: Long = 0,
    val allowed: Long = 0,
    val errors: Long = 0,
    val avgMs: Double = 0.0,
    val cacheHits: Long = 0,
    val staleHits: Long = 0,
)

data class QueryLogItem(
    val time: Long,
    val domain: String,
    val type: String,
    val blocked: Boolean,
    val latencyMs: Long,
    val result: String,
    val detail: String,
)

/** Small wrapper around the native Adthink engine (AdGuard dnsproxy inside). */
object EngineBridge {
    /** Last error surfaced to the UI; null when the last apply succeeded. */
    val lastError = MutableStateFlow<String?>(null)

    /** Unique block-rule count reported by the engine, when known. */
    val blockRuleCount = MutableStateFlow<Int?>(null)

    /** Which outbound proxy the last apply used (shown in anti-censorship settings). */
    val proxyStatus = MutableStateFlow<String?>(null)

    // Single background worker so blocklist reads/parsing and upstream setup never
    // run on the main thread, while still applying changes in order.
    private val exec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "adthink-engine-apply").apply { isDaemon = true }
    }

    fun reportError(message: String) {
        lastError.value = message
    }

    fun clearError() {
        lastError.value = null
    }

    /** Applies the stored configuration to the engine on a worker thread. */
    fun applyAsync(store: AppStore) {
        exec.execute { apply(store) }
    }

    /**
     * Pushes upstreams, QoS settings and rules to the native engine. Blocking:
     * call it from a worker thread (or via [applyAsync]). Returns true on success
     * and records the failure in [lastError] otherwise.
     */
    /** Tries common local proxy ports (Orbot: 9050 SOCKS5 / 8118 HTTP, then 1080 SOCKS5). */
    fun detectAutoProxy(): String? {
        val candidates = listOf(
            Triple("127.0.0.1", 9050, "socks5://127.0.0.1:9050"),
            Triple("127.0.0.1", 8118, "http://127.0.0.1:8118"),
            Triple("127.0.0.1", 1080, "socks5://127.0.0.1:1080"),
        )
        for ((host, port, url) in candidates) {
            val ok = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), 150)
                    true
                }
            }.getOrDefault(false)
            if (ok) return url
        }
        return null
    }

    @Synchronized
    fun apply(store: AppStore): Boolean {
        var err: String? = null
        val profile = store.selectedProfile()
        if (profile.urls.isNotEmpty()) {
            val qos = store.qos()
            var proxy = ""
            if (qos.autoProxy) {
                val found = detectAutoProxy()
                if (found != null) {
                    proxy = found
                    proxyStatus.value = "Auto proxy: $found"
                } else {
                    proxyStatus.value = "Auto proxy: no local proxy found (start Orbot or set a proxy URL)"
                }
            } else if (qos.proxyUrl.trim().isNotEmpty()) {
                proxy = qos.proxyUrl.trim()
                proxyStatus.value = "Proxy: $proxy"
            } else {
                proxyStatus.value = "Direct connection (no proxy)"
            }
            var urls = profile.urls
            if (qos.encryptedOnly) {
                val lower = { s: String -> s.trim().lowercase() }
                urls = urls.filter { raw ->
                    val l = lower(raw)
                    l.startsWith("https://") || l.startsWith("h3://") || l.startsWith("doh3://") ||
                        l.startsWith("quic://") || l.startsWith("doq://") || l.startsWith("tls://") ||
                        l.startsWith("dot://") || l.startsWith("sdns://")
                }
                if (urls.isEmpty()) {
                    err = "Encrypted DNS only is on, but this server profile has no encrypted DNS server (https://, tls://, quic://, h3://, sdns://)."
                }
            }
            if (err == null) {
                runCatching {
                    // QoS first: it sets the bootstrap servers the upstreams use.
                    Engine.setQos(
                        qos.cacheEnabled,
                        qos.cacheEntries.toLong(),
                        qos.minTtlSec.toLong(),
                        qos.maxTtlSec.toLong(),
                        qos.bootstrap,
                        qos.staleOnError,
                    )
                    Engine.setProxy(proxy)
                    Engine.setEncryptedOnly(qos.encryptedOnly)
                    Engine.setPostQuantum(qos.postQuantum)
                    Engine.setUpstreams(
                        urls.joinToString(","),
                        profile.mode,
                        qos.timeoutMs.toLong(),
                        qos.preferIpv6,
                        qos.insecure,
                    )
                }.onFailure {
                    err = "DNS/QoS config error: ${it.message ?: it.javaClass.simpleName}"
                }
            }
        } else {
            err = "No DNS server configured"
        }
        runCatching {
            val count = Engine.setRules(store.composeBlockRules(), store.composeAllowRules())
            blockRuleCount.value = count.toInt()
        }.onFailure {
            if (err == null) err = "Blocklist error: ${it.message ?: it.javaClass.simpleName}"
        }
        lastError.value = err
        return err == null
    }

    fun isEngineRunning(): Boolean = runCatching { Engine.running() }.getOrDefault(true)

    fun stats(): EngineStats = runCatching {
        val o = JSONObject(Engine.statsJson())
        EngineStats(
            total = o.optLong("total", 0),
            blocked = o.optLong("blocked", 0),
            allowed = o.optLong("allowed", 0),
            errors = o.optLong("errors", 0),
            avgMs = o.optDouble("avgMs", 0.0),
            cacheHits = o.optLong("cacheHits", 0),
            staleHits = o.optLong("staleHits", 0),
        )
    }.getOrDefault(EngineStats())

    fun queryLog(limit: Int = 200): List<QueryLogItem> = runCatching {
        val arr = JSONArray(Engine.queryLogJson(limit.toLong()))
        val out = ArrayList<QueryLogItem>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out.add(
                QueryLogItem(
                    time = o.optLong("time", 0),
                    domain = o.optString("domain", ""),
                    type = o.optString("type", "A"),
                    blocked = o.optBoolean("blocked", false),
                    latencyMs = o.optLong("latencyMs", 0),
                    result = o.optString("result", "ok"),
                    detail = o.optString("detail", ""),
                )
            )
        }
        out
    }.getOrDefault(emptyList())

    fun version(): String = runCatching { Engine.version() }.getOrDefault("Adthink Engine")

    fun clearLog() {
        runCatching { Engine.clearQueryLog() }
    }
}
