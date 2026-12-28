package com.v2ray.ang.wgcore

/** JNI bridge to setsockopt (libwgttl.so); works on every Android version. */
object Ttl {
    init { System.loadLibrary("wgttl") }
    @JvmStatic external fun set(fd: Int, ttl: Int, v6: Boolean): Int
}
