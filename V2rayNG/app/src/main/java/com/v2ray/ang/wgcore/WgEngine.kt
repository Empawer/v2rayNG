package com.v2ray.ang.wgcore

import org.bouncycastle.crypto.digests.Blake2sDigest
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

/** Optional settings; the defaults are the ones tuned by the user. No logging anywhere. */
data class Amnezia(val jc: Int = 4, val jmin: Int = 10, val jmax: Int = 30,
                   val s1: Int = 0, val s2: Int = 0, val s4: Int = 0,
                   val h: List<String> = listOf("1", "2", "3", "4"), val i: List<String> = emptyList())
data class Decoy(val sni: String = "www.google.com", val alpn: List<String> = listOf("h3"),
                 val count: Int = 1, val ttl: Int = 3, val fallback: Int = 3000)
data class FastConnect(val maxTime: Double = 0.3, val attempts: Int = 150, val pings: Int = 5,
                       val maxPing: Double = 200.0, val maxLoss: Int = 0)
class WgConfig(val privateKey: ByteArray, val peerKey: ByteArray, val endpoint: InetSocketAddress,
               val psk: ByteArray = ByteArray(32), val reserved: ByteArray = ByteArray(3),
               val keepalive: Int = 25, val amnezia: Amnezia? = Amnezia(), val decoy: Decoy? = Decoy(),
               val fast: FastConnect? = FastConnect())

private val rnd = SecureRandom()
private fun random(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }
private fun cat(vararg p: ByteArray): ByteArray {
    val out = ByteArray(p.sumOf { it.size }); var o = 0
    for (x in p) { x.copyInto(out, o); o += x.size }
    return out
}
private fun be(v: Long, n: Int) = ByteArray(n) { (v ushr (8 * (n - 1 - it))).toByte() }
private fun le(v: Long, n: Int) = ByteArray(n) { (v ushr (8 * it)).toByte() }
private fun leLong(b: ByteArray, o: Int, n: Int) = ByteBuffer.wrap(b.copyOfRange(o, o + n).copyOf(8)).order(ByteOrder.LITTLE_ENDIAN).long

internal object Crypto {
    fun hash(vararg p: ByteArray): ByteArray = blake(32, null, cat(*p))
    fun blake(size: Int, key: ByteArray?, data: ByteArray): ByteArray {
        val d = if (key == null) Blake2sDigest(size * 8) else Blake2sDigest(key, size, null, null)
        d.update(data, 0, data.size)
        return ByteArray(size).also { d.doFinal(it, 0) }
    }
    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val m = HMac(Blake2sDigest(256)); m.init(KeyParameter(key)); m.update(data, 0, data.size)
        return ByteArray(32).also { m.doFinal(it, 0) }
    }
    fun kdf(key: ByteArray, data: ByteArray, n: Int): List<ByteArray> {
        val t0 = hmac(key, data); var prev = ByteArray(0)
        return (1..n).map { prev = hmac(t0, cat(prev, byteArrayOf(it.toByte()))); prev }
    }
    fun aead(encrypt: Boolean, key: ByteArray, counter: Long, data: ByteArray, ad: ByteArray = ByteArray(0)): ByteArray {
        val c = ChaCha20Poly1305()
        c.init(encrypt, AEADParameters(KeyParameter(key), 128, cat(ByteArray(4), le(counter, 8)), ad))
        val out = ByteArray(c.getOutputSize(data.size))
        val n = c.processBytes(data, 0, data.size, out, 0)
        c.doFinal(out, n)
        return out
    }
    fun pub(priv: ByteArray) = ByteArray(32).also { X25519.generatePublicKey(priv, 0, it, 0) }
    fun dh(priv: ByteArray, peer: ByteArray) = ByteArray(32).also {
        check(X25519.calculateAgreement(priv, 0, peer, 0, it, 0)) { "bad peer key" }
    }
}

internal object QuicDecoy {
    private val salt = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a".chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun hmac(key: ByteArray, data: ByteArray) = javax.crypto.Mac.getInstance("HmacSHA256")
        .run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }
    private fun expand(secret: ByteArray, label: String, n: Int): ByteArray {
        val full = "tls13 $label".toByteArray()
        return hmac(secret, cat(be(n.toLong(), 2), byteArrayOf(full.size.toByte()), full, byteArrayOf(0, 1))).copyOf(n)
    }
    private fun vec(d: ByteArray, size: Int = 2) = cat(be(d.size.toLong(), size), d)
    private fun ext(t: Int, d: ByteArray) = cat(be(t.toLong(), 2), vec(d))
    private fun vi(n: Int) = if (n < 64) byteArrayOf(n.toByte()) else be((n or 0x4000).toLong(), 2)
    private fun words(vararg w: Int) = cat(*w.map { be(it.toLong(), 2) }.toTypedArray())
    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun clientHello(sni: String, alpn: List<String>): ByteArray {
        val params = listOf(1 to "80007530", 4 to "80f00000", 5 to "80600000", 6 to "80600000",
            7 to "80600000", 8 to "4064", 9 to "4067", 15 to "")
            .map { (k, v) -> cat(vi(k), vi(v.length / 2), hex(v)) }
        val exts = cat(
            ext(0, vec(cat(byteArrayOf(0), vec(java.net.IDN.toASCII(sni).toByteArray())))),
            ext(10, vec(words(29, 23, 24))),
            ext(13, vec(words(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601))),
            ext(16, vec(cat(*alpn.map { vec(it.toByteArray(), 1) }.toTypedArray()))),
            ext(43, vec(byteArrayOf(3, 4), 1)),
            ext(45, vec(byteArrayOf(1), 1)),
            ext(51, vec(cat(words(29), vec(random(32))))),
            ext(57, cat(*params.toTypedArray())))
        val body = cat(byteArrayOf(3, 3), random(32), byteArrayOf(0), vec(words(0x1301, 0x1302, 0x1303)),
            byteArrayOf(1, 0), vec(exts))
        return cat(byteArrayOf(1), vec(body, 3))
    }

    fun initial(sni: String, alpn: List<String>): ByteArray {
        val dcid = random(8)
        val client = expand(hmac(salt, dcid), "client in", 32)
        val hello = clientHello(sni, alpn)
        var head = cat(byteArrayOf(0xc3.toByte(), 0, 0, 0, 1), vec(dcid, 1), byteArrayOf(0, 0))
        val pad = 1200 - head.size - 2 - 4 - 16
        val frames = cat(byteArrayOf(6, 0), vi(hello.size), hello).copyOf(pad)
        head = cat(head, vi(4 + frames.size + 16), ByteArray(4))
        val gcm = Cipher.getInstance("AES/GCM/NoPadding")
        gcm.init(Cipher.ENCRYPT_MODE, SecretKeySpec(expand(client, "quic key", 16), "AES"),
            GCMParameterSpec(128, expand(client, "quic iv", 12)))
        gcm.updateAAD(head)
        val sealed = gcm.doFinal(frames)
        val ecb = Cipher.getInstance("AES/ECB/NoPadding")
        ecb.init(Cipher.ENCRYPT_MODE, SecretKeySpec(expand(client, "quic hp", 16), "AES"))
        val mask = ecb.doFinal(sealed.copyOf(16))
        val out = cat(head, sealed)
        out[0] = (out[0].toInt() xor (mask[0].toInt() and 0x0f)).toByte()
        for (i in 0 until 4) out[head.size - 4 + i] = (out[head.size - 4 + i].toInt() xor mask[1 + i].toInt()).toByte()
        return out
    }
}

private class Session(val local: ByteArray, val remote: ByteArray, val tx: ByteArray, val rx: ByteArray) {
    val born = now(); var counter = 0L; private var top = -1L; private val seen = HashSet<Long>()
    fun fresh(n: Long) = n !in seen && n > top - 2048
    fun mark(n: Long) { seen.add(n); top = maxOf(top, n); if (seen.size > 4096) seen.removeAll { it <= top - 2048 } }
}
private class Pending(val idx: ByteArray, val e: ByteArray, val c: ByteArray, val h: ByteArray, val at: Double)

/**
 * @param setTtl sets the unicast TTL of the socket; returns the previous value, or -1 if it cannot.
 * @param verify one round trip inside the tunnel: milliseconds, or null if lost.
 */
class WgEngine(private val cfg: WgConfig, private val onPacket: (ByteArray) -> Unit,
               private val setTtl: (DatagramSocket, Int) -> Int,
               private val protect: (DatagramSocket) -> Unit = {},
               private val verify: ((Int) -> Double?)? = null) {
    private val am = cfg.amnezia
    private val h = (am?.h ?: listOf("1", "2", "3", "4")).map {
        val a = it.substringBefore('-').toLong(); a to it.substringAfter('-').toLong()
    }
    private var socket: DatagramSocket? = null
    private val sessions = LinkedHashMap<Int, Session>()
    private var current: Session? = null
    private var pending: Pending? = null
    private var tries = 0; private var unanswered = 0
    private var lastTx = 0.0; private var lastRx = now()
    @Volatile private var running = false
    @Volatile var connected = false; private set

    fun start() {
        running = true
        thread(isDaemon = true) {
            while (running) {
                runCatching { if (socket?.isClosed != false) openSocket() }
                runCatching { tick() }
                Thread.sleep(50)
            }
        }
    }

    @Synchronized fun stop() { running = false; connected = false; socket?.close() }

    @Synchronized private fun openSocket() {
        if (!running) return
        socket?.close()
        val s = DatagramSocket()
        try {
            protect(s)
            s.connect(InetSocketAddress(cfg.endpoint.hostString, cfg.endpoint.port))
        } catch (ex: Exception) {
            s.close()
            throw ex
        }
        s.receiveBufferSize = 7 shl 20; s.sendBufferSize = 7 shl 20
        socket = s
        thread(isDaemon = true) {
            val p = DatagramPacket(ByteArray(65535), 65535)
            while (running && !s.isClosed) {
                runCatching { p.length = p.data.size; s.receive(p); receive(p.data.copyOf(p.length)) }
            }
        }
    }

    private fun udp(data: ByteArray) { socket?.let { runCatching { it.send(DatagramPacket(data, data.size)) } } }

    private fun rawSend(msg: ByteArray, kind: Int) {
        if (h[kind - 1] == (kind.toLong() to kind.toLong())) cfg.reserved.copyInto(msg, 1, 0, 3)
        udp(cat(random((if (kind == 1) am?.s1 else am?.s4) ?: 0), msg))
        lastTx = now()
    }

    private fun header(kind: Int): ByteArray {
        val (a, b) = h[kind - 1]
        return le(a + (rnd.nextDouble() * (b - a + 1)).toLong(), 4)
    }

    private fun sendDecoy() {
        val d = cfg.decoy ?: return
        val s = socket ?: return
        if (unanswered > d.fallback) return
        // Never send a decoy that could reach the server when a TTL limit was asked for.
        val old = if (d.ttl > 0) setTtl(s, d.ttl) else 0
        if (old < 0) return
        try { repeat(d.count) { udp(QuicDecoy.initial(d.sni, d.alpn)) } }
        finally { if (d.ttl > 0) setTtl(s, old) }
    }

    private fun signature(spec: String): ByteArray = cat(*Regex("<(\\w+)\\s*([^>]*)>").findAll(spec).map { m ->
        val (tag, arg) = m.destructured
        when (tag) {
            "b" -> arg.trim().removePrefix("0x").chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            "r" -> random(arg.trim().toInt())
            "rc", "rd" -> {
                val abc = if (tag == "rd") "0123456789" else "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                ByteArray(arg.trim().toInt()) { abc[rnd.nextInt(abc.length)].code.toByte() }
            }
            "t" -> be(System.currentTimeMillis() / 1000, 4)
            "c" -> ByteArray(4)
            else -> error("unknown signature tag $tag")
        }
    }.toList().toTypedArray())

    private fun handshake() {
        unanswered++
        sendDecoy()
        am?.let { a ->
            a.i.forEach { udp(signature(it)) }
            repeat(a.jc) { udp(random(a.jmin + rnd.nextInt(maxOf(a.jmin, a.jmax) - a.jmin + 1))) }
        }
        var c = Crypto.hash("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray())
        var hs = Crypto.hash(Crypto.hash(c, "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray()), cfg.peerKey)
        val e = random(32); val ep = Crypto.pub(e)
        c = Crypto.kdf(c, ep, 1)[0]; hs = Crypto.hash(hs, ep)
        var (c2, k) = Crypto.kdf(c, Crypto.dh(e, cfg.peerKey), 2)
        val es = Crypto.aead(true, k, 0, Crypto.pub(cfg.privateKey), hs); hs = Crypto.hash(hs, es)
        val next = Crypto.kdf(c2, Crypto.dh(cfg.privateKey, cfg.peerKey), 2)
        c2 = next[0]; k = next[1]
        val ms = System.currentTimeMillis()
        val ts = Crypto.aead(true, k, 0, cat(be(0x400000000000000AL + ms / 1000, 8), be(ms % 1000 * 1000000, 4)), hs)
        hs = Crypto.hash(hs, ts)
        val idx = random(4)
        val body = cat(header(1), idx, ep, es, ts)
        // mac1 covers the message as built, before reserved bytes are inserted (as in the Python core)
        val msg = cat(body, Crypto.blake(16, Crypto.hash("mac1----".toByteArray(), cfg.peerKey), body), ByteArray(16))
        pending = Pending(idx, e, c2, hs, now())
        rawSend(msg, 1)
    }

    @Synchronized private fun receive(data: ByteArray) {
        for (kind in intArrayOf(2, 4)) {
            val pad = (if (kind == 2) am?.s2 else am?.s4) ?: 0
            if (data.size - pad < 32 || (kind == 2 && data.size - pad != 92)) continue
            val m = data.copyOfRange(pad, data.size)
            val (lo, hi) = h[kind - 1]
            val type = if (lo == kind.toLong() && hi == lo) (m[0].toLong() and 255) else leLong(m, 0, 4)
            if (type in lo..hi) { runCatching { if (kind == 2) response(m) else transport(m) }; return }
        }
    }

    private fun response(m: ByteArray) {
        val p = pending ?: return
        if (!m.copyOfRange(8, 12).contentEquals(p.idx)) return
        val er = m.copyOfRange(12, 44)
        var c = Crypto.kdf(p.c, er, 1)[0]; var hs = Crypto.hash(p.h, er)
        c = Crypto.kdf(c, Crypto.dh(p.e, er), 1)[0]
        c = Crypto.kdf(c, Crypto.dh(cfg.privateKey, er), 1)[0]
        val (c3, t, k) = Crypto.kdf(c, cfg.psk, 3); hs = Crypto.hash(hs, t)
        Crypto.aead(false, k, 0, m.copyOfRange(44, 60), hs)
        val (tx, rx) = Crypto.kdf(c3, ByteArray(0), 2)
        unanswered = 0
        val first = current == null
        val s = Session(p.idx, m.copyOfRange(4, 8), tx, rx)
        current = s; sessions[ByteBuffer.wrap(p.idx).order(ByteOrder.LITTLE_ENDIAN).int] = s
        while (sessions.size > 3) sessions.remove(sessions.keys.first())
        pending = null; lastRx = now()
        send(ByteArray(0))
        val f = cfg.fast
        if (!first) connected = true
        else if (f != null && verify != null && f.pings > 0 && tries < f.attempts) thread(isDaemon = true) { check(f, s) }
        else accept()
    }

    private fun accept() { tries = 0; connected = true }

    private fun check(f: FastConnect, s: Session) {
        val times = ArrayList<Double>(); var lost = 0
        for (n in 0 until f.pings) {
            val ms = verify!!.invoke(maxOf(f.maxPing * 2, 500.0).toInt())
            if (ms == null) lost++ else times.add(ms)
            if (lost > f.maxLoss) break
            Thread.sleep(50)
        }
        val ping = times.sorted().getOrNull(times.size / 2)
        synchronized(this) {
            if (current !== s) return
            if (ping != null && ping <= f.maxPing && lost <= f.maxLoss) accept()
            else { current = null; pending = null }
        }
    }

    private fun transport(m: ByteArray) {
        val s = sessions[ByteBuffer.wrap(m, 4, 4).order(ByteOrder.LITTLE_ENDIAN).int] ?: return
        val n = leLong(m, 8, 8)
        if (!s.fresh(n)) return
        val packet = Crypto.aead(false, s.rx, n, m.copyOfRange(16, m.size))
        s.mark(n); lastRx = now()
        if (packet.isNotEmpty()) onPacket(packet)
    }

    /** Sends one IP packet through the tunnel; an empty array is a keepalive. */
    @Synchronized fun send(packet: ByteArray) {
        val s = current ?: return
        if (now() - s.born > 180) return
        val padded = packet.copyOf((packet.size + 15) / 16 * 16)
        rawSend(cat(header(4), s.remote, le(s.counter, 8), Crypto.aead(true, s.tx, s.counter, padded)), 4)
        s.counter++
    }

    @Synchronized private fun tick() {
        if (!running) return
        val t = now()
        var s = current
        if (s != null && t - s.born > 180) { current = null; s = null; connected = false }
        val need = s == null || t - s.born > 120 || (t - lastRx > 15 && lastTx - lastRx > 10)
        val f = cfg.fast
        val picky = f != null && s == null && tries < f.attempts
        val wait = if (picky) f!!.maxTime else 5.0
        if (need && (pending == null || t - pending!!.at >= wait)) {
            if (picky) { tries++; if (tries > 1) openSocket() }
            handshake()
        }
        if (s != null && cfg.keepalive > 0 && t - lastTx > cfg.keepalive) send(ByteArray(0))
    }
}
