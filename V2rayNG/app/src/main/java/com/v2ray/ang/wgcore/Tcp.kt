package com.v2ray.ang.wgcore

import java.io.IOException
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.ThreadLocalRandom
import kotlin.math.cbrt
import kotlin.math.abs

/** Growable FIFO of bytes. */
internal class Bytes {
    private var a = ByteArray(4096); private var head = 0
    var size = 0; private set
    fun add(d: ByteArray, off: Int = 0) {
        val n = d.size - off
        if (head + size + n > a.size) {
            val to = if (size + n > a.size / 2) ByteArray(maxOf(a.size * 2, (size + n) * 2)) else a
            System.arraycopy(a, head, to, 0, size); a = to; head = 0
        }
        System.arraycopy(d, off, a, head + size, n); size += n
    }
    fun slice(off: Int, n: Int) = a.copyOfRange(head + off, head + off + minOf(n, size - off))
    fun drop(n: Int) { head += n; size -= n; if (size == 0) head = 0 }
}

internal fun now() = System.nanoTime() / 1e9

/**
 * Port of the Python TCP class. Every method runs on the stack's single loop thread.
 * Sequence numbers are Int: subtraction wraps exactly like diff() in the Python core.
 */
internal class Tcp(private val st: Stack, val dst: InetAddress, val port: Int, val lport: Int) {
    companion object {
        const val FIN = 1; const val SYN = 2; const val RST = 4; const val PSH = 8; const val ACK = 16
        const val RXMAX = 1 shl 20; const val TXMAX = 1 shl 21; const val CWMAX = 1 shl 22
    }
    private var mss = st.mtu - (if (dst.address.size == 16) 60 else 40)
    private var una = ThreadLocalRandom.current().nextInt(); private var nxt = una
    private var rcv = 0
    private val tx = Bytes(); private val rx = Bytes()
    private val ooo = LinkedHashMap<Int, Pair<ByteArray, Boolean>>()
    private var peerWnd = 65535; private var peerWs = 0
    private var cwnd = 10 * mss; private var ssthresh = 1 shl 20
    var state = "syn"; private set
    private var eof = false; private var closing = false; private var finSent = false
    private var error: String? = null
    private var rto = 1.0; private var timer: ScheduledFuture<*>? = null; private var retries = 0; private var dups = 0
    private var sacked = listOf<Pair<Int, Int>>()
    private var recover: Int? = null; private var allLost = false
    private var rtxPtr = 0; private var rtxOut = 0; private var rtxTime = 0.0
    private var srtt: Double? = null; private var rttvar = 0.0; private var sample: Pair<Int, Double>? = null
    private var wMax = 0; private var epoch = 0.0
    private var minRtt: Double? = null; private val bws = ArrayDeque<Double>()
    private var delivered = 0L; private var round = now(); private var fullBw = 0.0; private var flat = 0
    private var scaled = false; private var sack = false; private var lastOoo = 0
    private var unacked = 0; private var ackTimer: ScheduledFuture<*>? = null

    private var connecting: CompletableFuture<Unit>? = null
    private var reader: CompletableFuture<ByteArray>? = null
    private var writer: CompletableFuture<Unit>? = null

    private fun later(sec: Double, f: () -> Unit) = st.loop.schedule(Runnable { f() }, (sec * 1e6).toLong(), TimeUnit.MICROSECONDS)

    private fun wake() {
        connecting?.let { if (state != "syn") { connecting = null
            if (error != null) it.completeExceptionally(IOException(error)) else it.complete(Unit) } }
        reader?.let { if (rx.size > 0 || eof) { reader = null; deliver(it) } }
        writer?.let { if (tx.size <= TXMAX || state != "open") { writer = null; it.complete(Unit) } }
    }

    private fun segment(flags: Int, seq: Int, data: ByteArray = ByteArray(0)) {
        var opts = ByteArray(0)
        var wnd = maxOf(0, RXMAX - rx.size)
        if (flags and SYN != 0) {
            opts = byteArrayOf(2, 4, (mss shr 8).toByte(), mss.toByte(), 1, 3, 3, 7, 1, 1, 4, 2)
            wnd = minOf(wnd, 65535)
        } else {
            wnd = wnd shr (if (scaled) 7 else 0)
            if (ooo.isNotEmpty() && sack && data.isEmpty() && flags == ACK) opts = sackOption()
        }
        val b = ByteBuffer.allocate(20 + opts.size + data.size)
        b.putShort(lport.toShort()).putShort(port.toShort()).putInt(seq).putInt(if (flags and ACK != 0) rcv else 0)
        b.put(((5 + opts.size / 4) shl 4).toByte()).put(flags.toByte()).putShort(minOf(wnd, 65535).toShort())
        b.putShort(0).putShort(0).put(opts).put(data)
        st.sendIp(dst, 6, b.array(), 16)
    }

    private fun ack() {
        ackTimer?.cancel(false); unacked = 0; ackTimer = null
        if (state == "open") segment(ACK, nxt)
    }

    private fun sackOption(): ByteArray {
        val blocks = ArrayList<IntArray>()
        for ((start, end) in ooo.map { (k, v) -> (k - rcv) to (k - rcv + v.first.size) }.sortedWith(compareBy({ it.first }, { it.second }))) {
            if (blocks.isNotEmpty() && start <= blocks.last()[1]) blocks.last()[1] = maxOf(blocks.last()[1], end)
            else blocks.add(intArrayOf(start, end))
        }
        val last = lastOoo - rcv
        val top = blocks.sortedWith(compareBy({ !(it[0] <= last && last < maxOf(it[1], it[0] + 1)) }, { -it[1] })).take(4)
        val b = ByteBuffer.allocate(4 + 8 * top.size)
        b.put(1).put(1).put(5).put((2 + 8 * top.size).toByte())
        for (x in top) b.putInt(rcv + x[0]).putInt(rcv + x[1])
        return b.array()
    }

    private fun arm() { if (timer == null) timer = later(rto, ::timeout) }
    private fun disarm() { timer?.cancel(false); timer = null }

    private fun timeout() {
        timer = null
        if (state == "closed") return
        if (++retries > 8) return abort("timeout")
        rto = minOf(rto * 2, 20.0)
        if (state == "syn") { segment(SYN, una); return arm() }
        if (tx.size == 0) {
            if (finSent) { segment(ACK or FIN, nxt - 1); arm() }
            return
        }
        if (peerWnd == 0) {                                   // zero window probe
            segment(ACK, una, tx.slice(0, 1))
            if (nxt == una) nxt = una + 1
            return arm()
        }
        congestion(2 * mss)
        enterRecovery(true)
        pump()
        arm()
    }

    /** BBR-like: window = 2.5 x best delivery rate x lowest RTT; loss does not shrink it. */
    private fun rateControl(n: Int) {
        val t = now()
        delivered += n
        if (flat < 6) cwnd = minOf(cwnd + n, CWMAX)
        val r = srtt ?: return
        if (t - round < maxOf(r, 0.01)) return
        bws.addLast(delivered / (t - round)); if (bws.size > 10) bws.removeFirst()
        delivered = 0; round = t
        val best = bws.max()
        if (best > fullBw * 1.25) { fullBw = best; flat = 0 } else flat++
        if (flat >= 6) cwnd = minOf(maxOf(2.5 * best * minRtt!!, 32.0 * mss), CWMAX.toDouble()).toInt()
    }

    private fun congestion(to: Int? = null) {
        if (st.bbr) return
        wMax = cwnd; epoch = now()
        ssthresh = maxOf((cwnd * 0.7).toInt(), 4 * mss)
        cwnd = to ?: ssthresh
    }

    private fun enterRecovery(all: Boolean = false) {
        recover = nxt; allLost = all; sample = null
        rtxPtr = una; rtxOut = 0
    }

    private fun retransmit(off: Int, n: Int) {
        segment(ACK or PSH, una + off, tx.slice(off, n))
        rtxPtr = una + off + n
        rtxOut += n
    }

    private fun pump() {
        if (state != "open") return
        val size = tx.size; val sent = minOf(nxt - una, size); var burst = 0
        var flight = sent - sacked.sumOf { it.second - it.first }
        val rec = recover
        if (rec != null) {
            var high = if (allLost) rec - una else if (sacked.isNotEmpty()) sacked.last().second - una else mss
            high = minOf(high, sent)
            val t = now()
            if (rtxOut != 0 && t - rtxTime > 1.5 * (srtt ?: 0.5) + 0.05) { rtxPtr = una; rtxOut = 0 }
            var off = maxOf(rtxPtr - una, 0)
            flight = sent - high + rtxOut
            for ((b, e) in sacked + ((una + high) to (una + high))) {
                val lo = b - una; val hi = e - una
                while (off < minOf(lo, high) && flight < cwnd && burst < 64) {
                    val n = minOf(mss, lo - off, high - off)
                    if (rtxOut == 0) rtxTime = t
                    retransmit(off, n)
                    off += n; flight += n; burst++
                }
                off = maxOf(off, hi)
            }
        }
        while (burst < 64) {
            val off = nxt - una
            val n = minOf(mss, size - off, minOf(peerWnd - off, cwnd - flight))
            if (n <= 0 || (n < mss && n < size - off && flight != 0)) break
            segment(ACK or PSH, nxt, tx.slice(off, n))
            nxt += n
            flight += n; burst++
            if (sample == null) sample = nxt to now()
        }
        if (closing && !finSent && nxt - una == tx.size) {
            segment(ACK or FIN, nxt)
            nxt += 1; finSent = true
        }
        if (tx.size > 0 || finSent) arm()
    }

    private fun onAck(ackNo: Int, wnd: Int, opts: ByteArray, hasData: Boolean) {
        peerWnd = wnd shl peerWs
        if (wnd == 0) retries = 0
        val acked = ackNo - una
        if (acked < 0 || ackNo - nxt > 0) return
        val before = sacked.sumOf { it.second - it.first }
        val blocks = ArrayList(sacked)
        var i = 0
        while (i + 1 < opts.size && opts[i].toInt() != 0) {
            if (opts[i].toInt() == 1) { i++; continue }
            val len = opts[i + 1].toInt() and 255
            if (len < 2) break
            if (opts[i].toInt() == 5) {
                var j = i + 2
                while (j < i + len - 7 && j + 8 <= opts.size) {
                    val bb = ByteBuffer.wrap(opts, j, 8); blocks.add(bb.int to bb.int); j += 8
                }
            }
            i += len
        }
        val merged = ArrayList<IntArray>()
        for ((lo, hi) in blocks.map { maxOf(it.first - ackNo, 0) to (it.second - ackNo) }.sortedWith(compareBy({ it.first }, { it.second }))) {
            if (hi <= lo || hi > nxt - ackNo) continue
            if (merged.isNotEmpty() && lo <= merged.last()[1]) merged.last()[1] = maxOf(merged.last()[1], hi)
            else merged.add(intArrayOf(lo, hi))
        }
        sacked = merged.map { (ackNo + it[0]) to (ackNo + it[1]) }
        val total = merged.sumOf { it[1] - it[0] }
        val newly = maxOf(total - before, 0)
        rtxOut = maxOf(rtxOut - newly - acked, 0)
        if (newly != 0 || acked != 0) rtxTime = now()
        if (acked != 0) {
            tx.drop(minOf(acked, tx.size))
            una = ackNo; retries = 0; dups = 0
            val s = sample
            if (s != null && ackNo - s.first >= 0) {
                val r = now() - s.second; sample = null
                minRtt = minOf(minRtt ?: r, r)
                val old = srtt
                if (old == null) { srtt = r; rttvar = r / 2 }
                else { rttvar = 0.75 * rttvar + 0.25 * abs(old - r); srtt = 0.875 * old + 0.125 * r }
            }
            srtt?.let { rto = minOf(maxOf(it + 4 * rttvar, 0.3), 20.0) }
            if (recover != null && ackNo - recover!! >= 0) recover = null
            if (!st.bbr && (recover == null || allLost)) grow(acked)
            disarm()
            wake()
        } else if (!hasData && nxt != una) dups++
        if (st.bbr && (newly != 0 || acked != 0)) rateControl(maxOf(acked + total - before, 0))
        if (recover == null && nxt != una && (dups >= 3 || total >= 3 * mss)) {
            congestion()
            enterRecovery()
        }
    }

    private fun grow(acked: Int) {
        cwnd = if (cwnd < ssthresh) cwnd + acked else {
            val w = wMax.toDouble() / mss
            val t = now() - epoch
            val d = t - cbrt(w * 0.75)
            val target = mss * (0.4 * d * d * d + w)
            maxOf(cwnd + (mss.toLong() * mss / maxOf(cwnd, 1)).toInt(), minOf(target.toInt(), cwnd + acked))
        }
        cwnd = minOf(cwnd, CWMAX)
    }

    fun input(seg: ByteArray) {
        val b = ByteBuffer.wrap(seg)
        val seq = b.getInt(4); val ackNo = b.getInt(8)
        val hlen = ((seg[12].toInt() and 255) shr 4) * 4
        val flags = seg[13].toInt() and 255
        val wnd = b.getShort(14).toInt() and 0xffff
        if (hlen < 20 || hlen > seg.size) return
        val data = seg.copyOfRange(hlen, seg.size)
        if (flags and RST != 0) return abort("connection reset")
        if (state == "syn") {
            if (flags and (SYN or ACK) != (SYN or ACK) || ackNo != una + 1) return
            var i = 20
            while (i < hlen && seg[i].toInt() != 0) {
                if (seg[i].toInt() == 1) { i++; continue }
                val len = if (i + 1 < hlen) seg[i + 1].toInt() and 255 else 0
                if (len < 2 || i + len > hlen) break
                when (seg[i].toInt()) {
                    2 -> mss = minOf(mss, b.getShort(i + 2).toInt() and 0xffff)
                    4 -> sack = true
                    3 -> { peerWs = minOf(seg[i + 2].toInt() and 255, 14); scaled = true }
                }
                i += len
            }
            una = ackNo; nxt = ackNo
            rcv = seq + 1
            peerWnd = wnd; state = "open"; retries = 0; rto = 1.0
            disarm(); ack(); return wake()
        }
        if (flags and ACK != 0) onAck(ackNo, wnd, seg.copyOfRange(20, hlen), data.isNotEmpty())
        val fin = flags and FIN != 0
        if (data.isNotEmpty() || fin) {
            val d = seq - rcv
            val urgent = d != 0 || ooo.isNotEmpty() || fin
            if (d > 0) {
                if (d < RXMAX && ooo.size < 1024) { ooo[seq] = data to fin; lastOoo = seq }
            } else {
                consume(seq, data, fin)
                while (true) {
                    val k = ooo.keys.firstOrNull { it - rcv <= 0 } ?: break
                    val v = ooo.remove(k)!!
                    consume(k, v.first, v.second)
                }
            }
            unacked++
            if (urgent || unacked >= 2) ack()
            else if (ackTimer == null) ackTimer = later(0.02, ::ack)
            wake()
        }
        pump()
        if (finSent && eof && una == nxt) drop()
    }

    private fun consume(seq: Int, data: ByteArray, fin: Boolean) {
        val skip = rcv - seq
        if (eof || skip > data.size || skip < 0) return
        val n = data.size - skip
        if (n > RXMAX - rx.size) return
        rx.add(data, skip); rcv += n
        if (fin) { rcv += 1; eof = true }
    }

    fun drop() {
        disarm(); ackTimer?.cancel(false); state = "closed"; eof = true
        st.tcp.remove(Stack.Key(dst, port, lport)); wake()
    }

    private fun abort(why: String) { error = why; eof = true; drop() }

    fun connect(f: CompletableFuture<Unit>) { connecting = f; segment(SYN, una); arm() }

    private fun deliver(f: CompletableFuture<ByteArray>) {
        val full = RXMAX - rx.size < RXMAX / 2
        val out = rx.slice(0, 65536); rx.drop(out.size)
        if (full && state == "open") ack()                    // window update
        if (out.isEmpty() && error != null) f.completeExceptionally(IOException(error)) else f.complete(out)
    }

    /** Completes with an empty array at end of stream. */
    fun read(f: CompletableFuture<ByteArray>) { if (rx.size > 0 || eof) deliver(f) else reader = f }

    fun write(data: ByteArray, f: CompletableFuture<Unit>) {
        if (state != "open" || closing) { f.completeExceptionally(IOException(error ?: "closed")); return }
        tx.add(data); pump()
        if (tx.size > TXMAX && state == "open") writer = f else f.complete(Unit)
    }

    fun close() {
        if (state == "syn") return drop()
        if (state == "open" && !closing) { closing = true; pump(); reap(rcv) }
    }

    private fun reap(lastRcv: Int) {
        if (state != "open") return
        later(60.0) { if (state == "open") { if (rcv == lastRcv) abort("closed: idle after half-close") else reap(rcv) } }
    }
}
