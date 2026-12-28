package com.v2ray.ang.wgcore

/**
 * Per profile settings of our core, stored in ProfileItem.wgOptions as "key=value&key=value".
 * Only values that differ from [defaults] are stored, so old profiles get the defaults.
 */
object WgOptions {
    val defaults: Map<String, String> = linkedMapOf(
        "decoy" to "1", "sni" to "www.google.com", "alpn" to "h3", "count" to "1", "ttl" to "3", "fallback" to "3000",
        "fast" to "1", "max_time" to "0.3", "attempts" to "150", "pings" to "5", "max_ping" to "200", "max_loss" to "0",
        "amnezia" to "1", "jc" to "4", "jmin" to "10", "jmax" to "30", "s1" to "0", "s2" to "0", "s4" to "0",
        "h1" to "1", "h2" to "2", "h3" to "3", "h4" to "4", "i1" to "", "i2" to "", "i3" to "", "i4" to "", "i5" to "",
        "keepalive" to "25", "upload_cc" to "bbr",
    )
    val switches = listOf("decoy", "fast", "amnezia")
    val decoyKeys = listOf("sni", "alpn", "count", "ttl", "fallback")
    val fastKeys = listOf("max_time", "attempts", "pings", "max_ping", "max_loss")
    val amneziaKeys = listOf("jc", "jmin", "jmax", "s1", "s2", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5")
    val generalKeys = listOf("keepalive", "upload_cc")

    private fun esc(v: String) = v.replace("%", "%25").replace("&", "%26").replace("=", "%3D")
    private fun unesc(v: String) = v.replace("%3D", "=").replace("%26", "&").replace("%25", "%")

    fun decode(text: String?): Map<String, String> {
        val out = LinkedHashMap(defaults)
        text?.split('&')?.forEach {
            val i = it.indexOf('=')
            if (i > 0 && it.substring(0, i) in defaults) out[it.substring(0, i)] = unesc(it.substring(i + 1))
        }
        return out
    }

    fun encode(values: Map<String, String>): String? = values
        .filter { (k, v) -> defaults[k] != null && defaults[k] != v }
        .entries.joinToString("&") { "${it.key}=${esc(it.value)}" }.ifEmpty { null }

    fun with(text: String?, key: String, value: String): String? = encode(decode(text) + (key to value))

    /** The engine configuration; a value that cannot be read falls back to its default. */
    fun toConfig(text: String?, privateKey: ByteArray, peerKey: ByteArray, endpoint: java.net.InetSocketAddress,
                 psk: ByteArray, reserved: ByteArray): WgConfig {
        val v = decode(text)
        fun str(k: String) = v.getValue(k).trim()
        fun int(k: String, min: Int, max: Int) = (str(k).toIntOrNull() ?: defaults.getValue(k).toInt()).coerceIn(min, max)
        fun num(k: String, min: Double, max: Double) =
            (str(k).toDoubleOrNull()?.takeIf { it.isFinite() } ?: defaults.getValue(k).toDouble()).coerceIn(min, max)
        fun on(k: String) = str(k) == "1"
        val range = Regex("\\d{1,10}(-\\d{1,10})?")
        val decoy = if (!on("decoy")) null else Decoy(
            sni = str("sni").ifEmpty { defaults.getValue("sni") },
            alpn = str("alpn").split(',').map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { listOf("h3") },
            count = int("count", 0, 20), ttl = int("ttl", 0, 255), fallback = int("fallback", 0, Int.MAX_VALUE),
        )
        val fast = if (!on("fast")) null else FastConnect(
            maxTime = num("max_time", 0.05, 30.0), attempts = int("attempts", 0, 100000), pings = int("pings", 0, 50),
            maxPing = num("max_ping", 1.0, 60000.0), maxLoss = int("max_loss", 0, 50),
        )
        val amnezia = if (!on("amnezia")) null else {
            val jmin = int("jmin", 0, 1280)
            Amnezia(
                jc = int("jc", 0, 128), jmin = jmin, jmax = maxOf(jmin, int("jmax", 0, 1280)),
                s1 = int("s1", 0, 1280), s2 = int("s2", 0, 1280), s4 = int("s4", 0, 64),
                h = (1..4).map { str("h$it").takeIf { s -> range.matches(s) } ?: "$it" },
                i = (1..5).map { str("i$it") }.filter { it.isNotEmpty() },
            )
        }
        return WgConfig(privateKey, peerKey, endpoint, psk, reserved, int("keepalive", 0, 65535), amnezia, decoy, fast)
    }
}
