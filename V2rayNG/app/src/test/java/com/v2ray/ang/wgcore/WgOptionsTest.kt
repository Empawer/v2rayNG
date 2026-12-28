package com.v2ray.ang.wgcore

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import java.net.InetSocketAddress

class WgOptionsTest {
    private fun config(text: String?) =
        WgOptions.toConfig(text, ByteArray(32), ByteArray(32), InetSocketAddress.createUnresolved("a.example", 1), ByteArray(32), ByteArray(3))

    @Test
    fun `missing options give the tuned defaults`() {
        val c = config(null)
        assertEquals(4, c.amnezia!!.jc)
        assertEquals(3, c.decoy!!.ttl)
        assertEquals(200.0, c.fast!!.maxPing)
        assertEquals(150, c.fast!!.attempts)
    }

    @Test
    fun `switches turn features off and defaults are not stored`() {
        val off = WgOptions.with(null, "decoy", "0")
        assertEquals("decoy=0", off)
        assertNull(config(off).decoy)
        assertNull(WgOptions.with(off, "decoy", "1"))
    }

    @Test
    fun `values survive encoding and bad values fall back`() {
        val text = WgOptions.with(WgOptions.with(null, "i1", "<b 0x0102><r 4>"), "ttl", "abc")
        assertEquals("<b 0x0102><r 4>", WgOptions.decode(text)["i1"])
        assertEquals(3, config(text).decoy!!.ttl)
    }
}
