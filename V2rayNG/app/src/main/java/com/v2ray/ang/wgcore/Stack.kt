package com.v2ray.ang.wgcore

import java.io.DataInputStream
import java.io.IOException
import java.net.*
import java.nio.ByteBuffer
import java.util.concurrent.*
import kotlin.concurrent.thread

/**
 * Userspace IP stack plus a local SOCKS5 server (CONNECT and UDP ASSOCIATE).
 * [addresses] are the tunnel addresses (at most one IPv4 and one IPv6). No logging.
 */
class Stack(cfg: WgConfig, private val addresses: List<InetAddress>, private val dns: InetAddress,
            setTtl: (DatagramSocket, Int) -> Int, internal val mtu: Int = 1280, internal val bbr: Boolean = true,
            private val user: String? = null, private val password: String? = null,
            protect: (DatagramSocket) -> Unit = {}) {
    internal data class Key(val dst: InetAddress, val port: Int, val lport: Int)

    /** All TCP and UDP state lives on this one thread, like the asyncio loop in Python. */
    internal val loop = ScheduledThreadPoolExecutor(1).apply {
        removeOnCancelPolicy = true
        rejectedExecutionHandler = ThreadPoolExecutor.DiscardPolicy()
    }
    internal val tcp = HashMap<Key, Tcp>()
    private val udp = HashMap<Int, (InetAddress, Int, ByteArray) -> Unit>()
    // bounded, unlike the Python cache: it must not grow for weeks
    private val cache = object : LinkedHashMap<String, Pair<InetAddress, Long>>(64, 0.75f, true) {
        override fun removeEldestEntry(e: MutableMap.MutableEntry<String, Pair<InetAddress, Long>>?) = size > 512
    }
    private val clients = ConcurrentHashMap.newKeySet<Socket>()
    private var server: ServerSocket? = null
    val engine = WgEngine(cfg, { p -> loop.execute { runCatching { input(p) } } }, setTtl, protect, ::ping)

    /** Returns the SOCKS5 port actually bound on 127.0.0.1. */
    fun start(port: Int = 0): Int {
        val s = ServerSocket(port, 128, InetAddress.getByName("127.0.0.1"))
        server = s
        engine.start()
        thread(isDaemon = true) {
            while (!s.isClosed) {
                val c = runCatching { s.accept() }.getOrNull() ?: continue
                clients.add(c)
                thread(isDaemon = true) {
                    try { socks(c) } catch (_: Exception) { } finally { runCatching { c.close() }; clients.remove(c) }
                }
            }
        }
        return s.localPort
    }

    @Volatile private var stopped = false

    private fun <T> await(f: Future<T>): T {
        while (true) {
            try { return f.get(1, TimeUnit.SECONDS) }
            catch (e: TimeoutException) { if (stopped) throw IOException("stopped") }
        }
    }

    fun stop() {
        stopped = true
        runCatching { onLoop { tcp.values.toList().forEach { it.drop() } } }
        runCatching { server?.close() }
        clients.forEach { runCatching { it.close() } }
        engine.stop()
        loop.shutdownNow()
    }

    private fun <T> onLoop(f: () -> T): T = loop.submit(Callable { f() }).get(10, TimeUnit.SECONDS)

    private fun freePort(): Int {
        val used = tcp.keys.mapTo(HashSet()) { it.lport }
        while (true) { val p = (20000..60000).random(); if (p !in used && p !in udp) return p }
    }

    private fun source(dst: InetAddress) = addresses.firstOrNull { it.address.size == dst.address.size }

    private fun sum(vararg parts: ByteArray): Int {
        var s = 0L
        for (b in parts) {
            var i = 0
            while (i + 1 < b.size) { s += (b[i].toInt() and 255 shl 8) or (b[i + 1].toInt() and 255); i += 2 }
            if (i < b.size) s += b[i].toInt() and 255 shl 8
        }
        while (s shr 16 != 0L) s = (s and 0xffff) + (s shr 16)
        return s.toInt().inv() and 0xffff
    }

    internal fun sendIp(dst: InetAddress, proto: Int, payload: ByteArray, sumAt: Int) {
        val src = source(dst)?.address ?: return
        val d = dst.address; val n = payload.size; val v4 = d.size == 4
        val pseudo = if (v4) byteArrayOf(0, proto.toByte(), (n shr 8).toByte(), n.toByte())
                     else ByteBuffer.allocate(8).putInt(n).putInt(proto).array()
        payload[sumAt] = 0; payload[sumAt + 1] = 0
        var c = sum(src, d, pseudo, payload); if (c == 0) c = 0xffff
        payload[sumAt] = (c shr 8).toByte(); payload[sumAt + 1] = c.toByte()
        val h = ByteBuffer.allocate(if (v4) 20 else 40)
        if (v4) {
            h.put(0x45).put(0).putShort((20 + n).toShort()).putShort(0).putShort(0x4000).put(64).put(proto.toByte())
                .putShort(0).put(src).put(d)
            h.putShort(10, sum(h.array()).toShort())
        } else h.putInt(6 shl 28).putShort(n.toShort()).put(proto.toByte()).put(64).put(src).put(d)
        engine.send(h.array() + payload)
    }

    private fun sendUdp(dst: InetAddress, sport: Int, dport: Int, data: ByteArray) {
        val v4 = dst.address.size == 4
        if (data.size + 8 + (if (v4) 20 else 40) > mtu) return      // no fragmentation
        val u = ByteBuffer.allocate(8 + data.size).putShort(sport.toShort()).putShort(dport.toShort())
            .putShort((8 + data.size).toShort()).putShort(0).put(data).array()
        sendIp(dst, 17, u, 6)
    }

    private fun input(p: ByteArray) {
        val b = ByteBuffer.wrap(p)
        val proto: Int; val src: ByteArray; val from: Int; val to: Int
        if ((p[0].toInt() and 255) shr 4 == 4) {
            if (b.getShort(6).toInt() and 0x3fff != 0) return       // fragments are dropped
            from = (p[0].toInt() and 15) * 4; to = b.getShort(2).toInt() and 0xffff
            proto = p[9].toInt(); src = p.copyOfRange(12, 16)
        } else {
            from = 40; to = 40 + (b.getShort(4).toInt() and 0xffff)
            proto = p[6].toInt(); src = p.copyOfRange(8, 24)
        }
        if (to > p.size || to - from < 8) return
        val seg = p.copyOfRange(from, to)
        val sport = (seg[0].toInt() and 255 shl 8) or (seg[1].toInt() and 255)
        val dport = (seg[2].toInt() and 255 shl 8) or (seg[3].toInt() and 255)
        val ip = InetAddress.getByAddress(src)
        if (proto == 6 && seg.size >= 20) tcp[Key(ip, sport, dport)]?.input(seg)
        else if (proto == 17) udp[dport]?.invoke(ip, sport, seg.copyOfRange(8, seg.size))
    }

    private fun dnsQuery(id: ByteArray, name: String, type: Int): ByteArray {
        val labels = IDN.toASCII(name.trimEnd('.')).split('.')
        var q = id + byteArrayOf(1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        for (l in labels) q += byteArrayOf(l.length.toByte()) + l.toByteArray()
        return q + byteArrayOf(0, 0, type.toByte(), 0, 1)
    }

    private fun exchange(q: ByteArray, timeoutMs: Long): ByteArray? {
        val f = CompletableFuture<ByteArray>()
        val port = onLoop {
            val p = freePort()
            udp[p] = { ip, sport, data -> if (ip == dns && sport == 53) f.complete(data) }
            sendUdp(dns, p, 53, q)
            p
        }
        return try { f.get(timeoutMs, TimeUnit.MILLISECONDS) } catch (e: TimeoutException) { null }
        finally { onLoop { udp.remove(port) } }
    }

    private fun ping(timeoutMs: Int): Double? {
        val start = System.nanoTime()
        val id = byteArrayOf((0..255).random().toByte(), (0..255).random().toByte())
        return exchange(dnsQuery(id, "cloudflare.com", 1), timeoutMs.toLong())?.let { (System.nanoTime() - start) / 1e6 }
    }

    private fun resolve(host: String): InetAddress {
        if (host.contains(':') || Regex("\\d{1,3}(\\.\\d{1,3}){3}").matches(host)) return InetAddress.getByName(host)
        val hit = synchronized(cache) { cache[host] }
        if (hit != null && hit.second > System.currentTimeMillis()) return hit.first
        for ((size, type) in listOf(4 to 1, 16 to 28)) {
            if (addresses.none { it.address.size == size }) continue
            for (wait in longArrayOf(700, 1000, 1500, 2000)) {
                val id = byteArrayOf((0..255).random().toByte(), (0..255).random().toByte())
                val q = dnsQuery(id, host, type)
                val r = exchange(q, wait) ?: continue
                val answer = runCatching { parse(r, id, q.size, type) }.getOrNull() ?: break
                synchronized(cache) { cache[host] = answer.first to System.currentTimeMillis() + answer.second.coerceIn(30, 600) * 1000 }
                return answer.first
            }
        }
        return hit?.first ?: throw IOException("cannot resolve")
    }

    private fun parse(r: ByteArray, id: ByteArray, start: Int, type: Int): Pair<InetAddress, Long>? {
        if (r[0] != id[0] || r[1] != id[1]) return null
        val b = ByteBuffer.wrap(r)
        var i = start
        repeat(b.getShort(6).toInt() and 0xffff) {
            while (r[i].toInt() != 0 && (r[i].toInt() and 255) < 0xc0) i += (r[i].toInt() and 255) + 1
            i += if ((r[i].toInt() and 255) >= 0xc0) 2 else 1
            val t = b.getShort(i).toInt(); val ttl = b.getInt(i + 4).toLong() and 0xffffffffL
            val n = b.getShort(i + 8).toInt() and 0xffff; i += 10
            if (t == type) return InetAddress.getByAddress(r.copyOfRange(i, i + n)) to ttl
            i += n
        }
        return null
    }

    private fun open(host: String, port: Int): Tcp {
        val until = System.currentTimeMillis() + 15000
        while (!engine.connected) { if (System.currentTimeMillis() > until) throw IOException("tunnel down"); Thread.sleep(20) }
        val ip = resolve(host)
        if (source(ip) == null) throw IOException("no tunnel address for this family")
        for (limit in longArrayOf(3500, 5000, 8000)) {
            val f = CompletableFuture<Unit>()
            val c = onLoop {
                val c = Tcp(this, ip, port, freePort())
                tcp[Key(ip, port, c.lport)] = c
                c.connect(f); c
            }
            try { f.get(limit, TimeUnit.MILLISECONDS); return c }
            catch (e: TimeoutException) { onLoop { c.drop() } }
        }
        throw IOException("connect timed out")
    }

    private fun readHost(i: DataInputStream, type: Int): String = when (type) {
        1 -> InetAddress.getByAddress(ByteArray(4).also { i.readFully(it) }).hostAddress!!
        4 -> InetAddress.getByAddress(ByteArray(16).also { i.readFully(it) }).hostAddress!!
        3 -> String(ByteArray(i.readUnsignedByte()).also { i.readFully(it) })
        else -> throw IOException("bad address type")
    }

    private fun socks(c: Socket) {
        c.tcpNoDelay = true
        val i = DataInputStream(c.getInputStream()); val o = c.getOutputStream()
        if (i.readUnsignedByte() != 5) return
        val methods = ByteArray(i.readUnsignedByte()).also { i.readFully(it) }
        val want = if (user != null) 2 else 0
        if (want.toByte() !in methods) { o.write(byteArrayOf(5, -1)); return }
        o.write(byteArrayOf(5, want.toByte()))
        if (user != null) {                                  // RFC 1929, so other apps cannot use the proxy
            i.readUnsignedByte()
            fun field() = String(ByteArray(i.readUnsignedByte()).also { i.readFully(it) })
            val ok = (field() == user) and (field() == password)
            o.write(byteArrayOf(1, if (ok) 0 else 1))
            if (!ok) return
        }
        i.readUnsignedByte(); val cmd = i.readUnsignedByte(); i.readUnsignedByte()
        val host = readHost(i, i.readUnsignedByte()); val port = i.readUnsignedShort()
        fun reply(code: Int, bound: Int = 0) = o.write(byteArrayOf(5, code.toByte(), 0, 1,
            if (bound == 0) 0 else 127, 0, 0, if (bound == 0) 0 else 1, (bound shr 8).toByte(), bound.toByte()))
        if (cmd == 3) return associate(c, ::reply)
        if (cmd != 1) return reply(7)
        val conn = try { open(host, port) } catch (e: Exception) { reply(4); return }
        reply(0)
        val down = thread(isDaemon = true) {
            runCatching {
                while (true) {
                    val f = CompletableFuture<ByteArray>()
                    loop.execute { conn.read(f) }
                    val d = await(f)
                    if (d.isEmpty()) break
                    o.write(d)
                }
                c.shutdownOutput()
            }.onFailure { runCatching { c.close() } }
        }
        try {
            val buf = ByteArray(65536)
            while (true) {
                val n = i.read(buf); if (n < 0) break
                val f = CompletableFuture<Unit>(); val d = buf.copyOf(n)
                loop.execute { conn.write(d, f) }
                await(f)
            }
            loop.execute { conn.close() }
            down.join()
        } finally { loop.execute { conn.close() } }
    }

    private fun associate(control: Socket, reply: (Int, Int) -> Unit) {
        val local = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val names = ConcurrentHashMap<String, InetAddress>()
        var peer: SocketAddress? = null
        val port = onLoop {
            val p = freePort()
            udp[p] = { ip, sport, data ->
                peer?.let { to ->
                    val a = ip.address
                    val m = byteArrayOf(0, 0, 0, if (a.size == 4) 1 else 4) + a +
                        byteArrayOf((sport shr 8).toByte(), sport.toByte()) + data
                    runCatching { local.send(DatagramPacket(m, m.size, to)) }
                }
            }
            p
        }
        val pump = thread(isDaemon = true) {
            val p = DatagramPacket(ByteArray(65535), 65535)
            while (!local.isClosed) runCatching {
                p.length = p.data.size; local.receive(p)
                if (peer == null) peer = p.socketAddress
                if (p.socketAddress != peer) return@runCatching
                val i = DataInputStream(p.data.inputStream(0, p.length))
                i.readUnsignedShort(); if (i.readUnsignedByte() != 0) return@runCatching
                val type = i.readUnsignedByte()
                val host = readHost(i, type); val dport = i.readUnsignedShort()
                val data = ByteArray(i.available()).also { i.readFully(it) }
                val ip = names[host] ?: resolve(host).also { if (names.size < 64) names[host] = it }
                loop.execute { sendUdp(ip, port, dport, data) }
            }
        }
        try {
            reply(0, local.localPort)
            while (control.getInputStream().read() >= 0) { }     // the association lives as long as this socket
        } finally { local.close(); pump.interrupt(); loop.execute { udp.remove(port) } }
    }
}
