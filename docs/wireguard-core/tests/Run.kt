import com.v2ray.ang.wgcore.*
import com.v2ray.ang.dto.entities.ProfileItem
fun main(a: Array<String>) {
    val p = ProfileItem("127.0.0.1", a[2], a[0], a[1], reserved = "84,215,129", mtu = 1280, wgOptions = a.getOrNull(3))
    val session = WgCore.newSession()
    val proxy = WgCore.collect(session) { WgCore.proxyFor(p, listOf("172.16.0.2/32", "2606:4700:110::2/128"), listOf("1.1.1.1")) }!!
    check(WgCore.proxyFor(p, listOf("172.16.0.2/32"), listOf("1.1.1.1")) == null) { "bridged outside a session" }
    println("${proxy.port} ${proxy.user} ${proxy.password}"); System.out.flush()
    readLine(); val t = System.currentTimeMillis(); session.close(); println("closed_ms=${System.currentTimeMillis() - t}")
}
