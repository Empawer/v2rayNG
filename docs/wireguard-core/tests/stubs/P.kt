package com.v2ray.ang.dto.entities
data class ProfileItem(var server: String? = null, var serverPort: String? = null, var secretKey: String? = null,
    var publicKey: String? = null, var preSharedKey: String? = null, var reserved: String? = null,
    var mtu: Int? = null, var wgOptions: String? = null)
