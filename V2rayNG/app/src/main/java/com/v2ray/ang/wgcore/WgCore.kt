package com.v2ray.ang.wgcore

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.handler.MmkvManager
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.UUID

/** Glue between the app and our WireGuard core. No logging. */
object WgCore {
    const val PREF = "pref_wireguard_core"
    const val CORE_OWN = "wireguard"
    const val CORE_XRAY = "xray"

    class Proxy(val port: Int, val user: String, val password: String)

    /** The stacks created while one config was being built; close() stops them. */
    class Session internal constructor() {
        private val stacks = ArrayList<Stack>()
        internal fun add(s: Stack) = synchronized(stacks) { stacks.add(s) }
        fun close() = synchronized(stacks) { stacks.forEach { runCatching { it.stop() } }; stacks.clear() }
    }

    private val active = ThreadLocal<Session?>()

    fun isSelected() = MmkvManager.decodeSettingsString(PREF, CORE_OWN) != CORE_XRAY

    fun newSession() = Session()

    /** Config building inside [block], on this thread, may use our core. */
    fun <T> collect(session: Session, block: () -> T): T {
        val old = active.get()
        active.set(session)
        return try { block() } finally { active.set(old) }
    }

    /** Config building inside [block] keeps Xray's WireGuard (proxy chains need it). */
    fun <T> xrayOnly(block: () -> T): T {
        val old = active.get()
        active.set(null)
        return try { block() } finally { active.set(old) }
    }

    /**
     * Starts our core for [p] and returns its local SOCKS5 proxy, or null when Xray's own WireGuard must be used
     * (no session, other core selected, or a config only export). Throws on an unusable profile.
     */
    fun proxyFor(p: ProfileItem, addresses: List<String>, dns: List<String>): Proxy? {
        val session = active.get() ?: return null
        if (!isSelected()) return null
        val local = addresses.map { InetAddress.getByName(it.substringBefore('/').trim()) }
            .distinctBy { it.address.size }
        val dnsIp = dns.firstOrNull { it.matches(Regex("\\d{1,3}(\\.\\d{1,3}){3}")) } ?: "1.1.1.1"
        val cfg = WgOptions.toConfig(
            p.wgOptions, key(p.secretKey), key(p.publicKey),
            InetSocketAddress.createUnresolved(p.server.orEmpty().trim().removeSurrounding("[", "]"), p.serverPort.orEmpty().trim().toInt()),
            if (p.preSharedKey.isNullOrBlank()) ByteArray(32) else key(p.preSharedKey),
            reserved(p.reserved),
        )
        val user = UUID.randomUUID().toString()
        val password = UUID.randomUUID().toString()
        val stack = Stack(
            cfg, local, InetAddress.getByName(dnsIp), ::androidSetTtl,
            mtu = (p.mtu ?: 1280).coerceIn(576, 1500),
            bbr = WgOptions.decode(p.wgOptions)["upload_cc"] != "cubic",
            user = user, password = password,
        )
        session.add(stack)
        return Proxy(stack.start(), user, password)
    }

    private fun key(text: String?): ByteArray =
        android.util.Base64.decode(text.orEmpty().trim(), android.util.Base64.DEFAULT)
            .also { require(it.size == 32) { "invalid WireGuard key" } }

    private fun reserved(text: String?): ByteArray {
        val parts = text.orEmpty().split(',').mapNotNull { it.trim().toIntOrNull() }
        return ByteArray(3) { parts.getOrElse(it) { 0 }.toByte() }
    }

}
