#include <jni.h>
#include <netinet/in.h>
#include <sys/socket.h>

/* Sets the hop limit and returns the previous one, or -1 on failure.
 * Java sockets are usually dual-stack: pass v6=false for an IPv4 destination (IP_TTL)
 * and v6=true for an IPv6 destination (IPV6_UNICAST_HOPS). */
JNIEXPORT jint JNICALL
Java_com_v2ray_ang_wgcore_Ttl_set(JNIEnv *env, jclass cls, jint fd, jint ttl, jboolean v6) {
    int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
    int opt = v6 ? IPV6_UNICAST_HOPS : IP_TTL;
    int old = 0, value = ttl, check = 0;
    socklen_t len = sizeof(old);
    if (getsockopt(fd, level, opt, &old, &len) != 0) return -1;
    if (setsockopt(fd, level, opt, &value, sizeof(value)) != 0) return -1;
    len = sizeof(check);
    if (getsockopt(fd, level, opt, &check, &len) != 0 || check != ttl) return -1;
    return old;
}
