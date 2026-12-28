package com.v2ray.ang.wgcore

import android.os.ParcelFileDescriptor
import java.net.DatagramSocket
import java.net.Inet6Address

/** Pass as setTtl to WgEngine. Returns the previous value, or -1 on failure. */
fun androidSetTtl(socket: DatagramSocket, ttl: Int): Int = runCatching {
    ParcelFileDescriptor.fromDatagramSocket(socket).use {
        Ttl.set(it.fd, ttl, socket.inetAddress is Inet6Address)
    }
}.getOrDefault(-1)
