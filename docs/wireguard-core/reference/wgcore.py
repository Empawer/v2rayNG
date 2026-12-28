#!/usr/bin/env python3
"""Userspace WireGuard / AmneziaWG / MASQUE core with SOCKS5 and HTTP proxies."""
import asyncio, base64, hashlib, hmac, ipaddress, json, logging, os, random, re, socket, struct, sys, time
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


log = logging.getLogger("wg")

# ---------- QUIC decoy ----------
SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

def expand(secret, label, n):
    full = b"tls13 " + label
    info = struct.pack("!HB", n, len(full)) + full + b"\0"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:n]

def vec(data, size=2): return len(data).to_bytes(size, "big") + data
def ext(t, data): return struct.pack("!H", t) + vec(data)
def vi(n): return bytes([n]) if n < 64 else struct.pack("!H", n | 0x4000)

def client_hello(sni, alpn, scid):
    params = b"".join(vi(k) + vi(len(v)) + v for k, v in (
        (1, b"\x80\x00\x75\x30"), (4, b"\x80\xf0\x00\x00"), (5, b"\x80\x60\x00\x00"),
        (6, b"\x80\x60\x00\x00"), (7, b"\x80\x60\x00\x00"), (8, b"\x40\x64"), (9, b"\x40\x67"), (15, scid)))
    exts = [
        ext(0, vec(b"\0" + vec(sni.encode("idna")))),
        ext(10, vec(struct.pack("!3H", 29, 23, 24))),
        ext(13, vec(struct.pack("!8H", 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601))),
        ext(16, vec(b"".join(vec(a.encode(), 1) for a in alpn))),
        ext(43, vec(b"\x03\x04", 1)),
        ext(45, vec(b"\x01", 1)),
        ext(51, vec(struct.pack("!H", 29) + vec(os.urandom(32)))),
        ext(57, params),
    ]
    body = (b"\x03\x03" + os.urandom(32) + b"\0" + vec(struct.pack("!3H", 0x1301, 0x1302, 0x1303))
            + b"\x01\0" + vec(b"".join(exts)))
    return b"\x01" + vec(body, 3)

def initial(sni, alpn=("h3",)):
    dcid, scid = os.urandom(8), b""
    secret = hmac.new(SALT, dcid, hashlib.sha256).digest()
    client = expand(secret, b"client in", 32)
    key, iv, hp = (expand(client, b"quic key", 16), expand(client, b"quic iv", 12),
                   expand(client, b"quic hp", 16))
    hello = client_hello(sni, alpn, scid)
    frames = b"\x06\x00" + vi(len(hello)) + hello            # CRYPTO frame, offset 0
    pn = 0
    head = b"\xc3\0\0\0\x01" + vec(dcid, 1) + vec(scid, 1) + b"\0"
    pad = 1200 - len(head) - 2 - 4 - 16                      # datagram of exactly 1200 bytes
    frames += bytes(pad - len(frames))
    head += vi(4 + len(frames) + 16)
    head += pn.to_bytes(4, "big")
    sealed = AESGCM(key).encrypt(iv, frames, head)          # nonce = iv XOR packet number (0)
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sealed[:16])
    out = bytearray(head + sealed)
    out[0] ^= mask[0] & 0x0F
    for i in range(4):
        out[len(head) - 4 + i] ^= mask[1 + i]
    return bytes(out)

class Decoy:
    def __init__(self, c):
        c = c or {}
        if str(c.get("enable", 0)) not in ("0", "1"):
            raise SystemExit("decoy.enable must be 0 or 1")
        self.enabled = bool(int(c.get("enable", 0)))
        m = re.match(r"\[([^\]]+)\]\(", c.get("sni", ""))
        self.sni = m[1] if m else c.get("sni") or "www.cloudflare.com"
        self.alpn = c.get("alpn") or ["h3"]
        self.fallback = int(c.get("fallback", 3))   # failed attempts before giving up on it
        self.count, self.ttl = int(c.get("count", 1)), int(c.get("ttl", 0))

    def send(self, transport):
        """ttl > 0: the decoy expires after that many hops (passes a nearby DPI, not the server)."""
        if not self.enabled: return
        wrapper = transport.get_extra_info("socket")
        raw = getattr(wrapper, "_sock", wrapper)     # synchronous send, so TTL surely applies
        if wrapper.family == socket.AF_INET6:
            level, opt = socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS
        else:
            level, opt = socket.IPPROTO_IP, socket.IP_TTL
        old = raw.getsockopt(level, opt)
        try:
            if self.ttl > 0: raw.setsockopt(level, opt, self.ttl)
            for _ in range(self.count):
                raw.send(initial(self.sni, self.alpn))
        finally:
            raw.setsockopt(level, opt, old)

# ---------- crypto ----------
def H(*p): return hashlib.blake2s(b"".join(p)).digest()
def HM(k, d): return hmac.new(k, d, hashlib.blake2s).digest()
def KDF(key, data, n):
    t0, out, prev = HM(key, data), [], b""
    for i in range(1, n + 1):
        prev = HM(t0, prev + bytes([i])); out.append(prev)
    return out
def nonce(n): return b"\0" * 4 + struct.pack("<Q", n)
def seal(k, n, data, ad=b""): return ChaCha20Poly1305(k).encrypt(nonce(n), data, ad)
def unseal(k, n, data, ad=b""): return ChaCha20Poly1305(k).decrypt(nonce(n), data, ad)
def pub(priv): return priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
def dh(priv, peer): return priv.exchange(X25519PublicKey.from_public_bytes(peer))
def hostport(s):
    h, p = s.rsplit(":", 1)
    return h.strip("[]"), int(p)

# ---------- AmneziaWG (all optional) ----------
class Noise:
    def __init__(self, c):
        c = {k.lower(): v for k, v in (c or {}).items() if v not in ("", None)}
        self.jc, self.jmin, self.jmax = (int(c.get(k, 0)) for k in ("jc", "jmin", "jmax"))
        self.s = [int(c.get(f"s{i}", 0)) for i in range(1, 5)]
        self.h = []
        for i in range(1, 5):            # "5" or a 2.0 range "5-100"
            a, _, b = str(c.get(f"h{i}", i)).partition("-")
            self.h.append((int(a), int(b or a)))
        self.sig = [c[f"i{i}"] for i in range(1, 6) if f"i{i}" in c]
        self.enabled = bool(c)

    def header(self, t): return struct.pack("<I", random.randint(*self.h[t - 1]))

    @staticmethod
    def signature(spec):
        out = b""
        for tag, arg in re.findall(r"<(\w+)\s*([^>]*)>", spec):
            if tag == "b": out += bytes.fromhex(arg.strip().removeprefix("0x"))
            elif tag == "r": out += os.urandom(int(arg))
            elif tag in ("rc", "rd"):
                abc = "0123456789" if tag == "rd" else "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                out += "".join(random.choices(abc, k=int(arg))).encode()
            elif tag == "t": out += struct.pack(">I", int(time.time()))
            elif tag == "c": out += struct.pack(">I", 0)
            else: raise ValueError(f"unknown signature tag <{tag}>")
        return out

    def preamble(self):
        yield from (self.signature(s) for s in self.sig)
        for _ in range(self.jc):
            yield os.urandom(random.randint(self.jmin, max(self.jmin, self.jmax)))

# ---------- WireGuard ----------
class Session:
    def __init__(self, local, remote, tx, rx):
        self.local, self.remote, self.tx, self.rx = local, remote, tx, rx
        self.born, self.counter, self.top, self.seen = time.monotonic(), 0, -1, set()

    def fresh(self, n):               # replay window
        return n not in self.seen and n > self.top - 2048

    def mark(self, n):
        self.seen.add(n); self.top = max(self.top, n)
        if len(self.seen) > 4096:
            self.seen = {x for x in self.seen if x > self.top - 2048}

class WireGuard(asyncio.DatagramProtocol):
    def __init__(self, cfg, on_packet):
        b = base64.b64decode
        self.priv = X25519PrivateKey.from_private_bytes(b(cfg["private_key"]))
        self.peer = b(cfg["peer_public_key"])
        self.psk = b(cfg["preshared_key"]) if cfg.get("preshared_key") else bytes(32)
        self.reserved = bytes(cfg.get("reserved") or [0, 0, 0])
        self.noise = Noise(cfg.get("amnezia"))
        self.decoy = Decoy(cfg.get("decoy"))
        self.unanswered = 0
        self.keepalive = cfg.get("keepalive", 25)
        self.on_packet, self.pending, self.sessions = on_packet, None, {}
        self.current, self.ready, self.last_tx = None, asyncio.Event(), 0
        self.last_rx = time.monotonic()
        fc = cfg.get("fastconnect") or {}
        if str(fc.get("enable", 0)) not in ("0", "1"):
            raise SystemExit("fastconnect.enable must be 0 or 1")
        self.fast = None
        if int(fc.get("enable", 0)):
            self.fast = float(fc.get("max_time", 0.5)), int(fc.get("attempts", 15))
        self.tries, self.verify, self.checking = 0, None, None
        self.pings = int(fc.get("pings", 5))
        self.max_ping, self.max_loss = float(fc.get("max_ping", 250)), int(fc.get("max_loss", 0))

    async def start(self, endpoint):
        loop = asyncio.get_running_loop()
        self.endpoint = endpoint
        await self.open_socket()
        self.task = loop.create_task(self.timers())

    async def open_socket(self):
        await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: self, remote_addr=hostport(self.endpoint))
        sock = self.udp.get_extra_info("socket")
        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try: sock.setsockopt(socket.SOL_SOCKET, opt, 7 << 20)
            except OSError: pass

    def connection_made(self, t): self.udp = t
    def error_received(self, e): log.warning("UDP error: %s", e)

    def raw_send(self, msg, kind):
        if self.noise.h[kind - 1] == (kind, kind):      # WARP reserved bytes
            msg = msg[:1] + self.reserved + msg[4:]
        self.udp.sendto(os.urandom(self.noise.s[0 if kind == 1 else 3]) + msg)
        self.last_tx = time.monotonic()

    def handshake(self):
        self.unanswered += 1
        if self.decoy.enabled and self.unanswered <= self.decoy.fallback:
            try: self.decoy.send(self.udp)
            except OSError as ex: log.warning("decoy: %s", ex)
        elif self.decoy.enabled and self.unanswered == self.decoy.fallback + 1:
            log.warning("no handshake with decoy, continuing without it")
        for p in self.noise.preamble():
            self.udp.sendto(p)
        C = H(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
        h = H(H(C, b"WireGuard v1 zx2c4 Jason@zx2c4.com"), self.peer)
        e = X25519PrivateKey.generate(); ep = pub(e)
        C = KDF(C, ep, 1)[0]; h = H(h, ep)
        C, k = KDF(C, dh(e, self.peer), 2)
        es = seal(k, 0, pub(self.priv), h); h = H(h, es)
        C, k = KDF(C, dh(self.priv, self.peer), 2)
        now = time.time_ns()
        ts = seal(k, 0, struct.pack(">QI", 0x400000000000000A + now // 10**9, now % 10**9), h)
        h = H(h, ts)
        idx = os.urandom(4)
        msg = self.noise.header(1) + idx + ep + es + ts
        msg += hashlib.blake2s(msg, key=H(b"mac1----", self.peer), digest_size=16).digest() + bytes(16)
        self.pending = (idx, e, C, h, time.monotonic())
        self.raw_send(msg, 1)

    def datagram_received(self, data, addr):
        try:
            for kind, pad, size in ((2, self.noise.s[1], 92), (4, self.noise.s[3], None)):
                m = data[pad:]
                if len(m) < 32 or (size and len(m) != size):
                    continue
                lo, hi = self.noise.h[kind - 1]
                typ = m[:4] if (lo, hi) != (kind, kind) else m[:1] + bytes(3)
                if lo <= struct.unpack("<I", typ)[0] <= hi:
                    return self.on_response(m) if kind == 2 else self.on_data(m)
        except Exception as ex:
            log.debug("bad packet: %r", ex)

    def on_response(self, m):
        if not self.pending or m[8:12] != self.pending[0]:
            return
        idx, e, C, h, _ = self.pending
        er = m[12:44]
        C = KDF(C, er, 1)[0]; h = H(h, er)
        C = KDF(C, dh(e, er), 1)[0]
        C = KDF(C, dh(self.priv, er), 1)[0]
        C, t, k = KDF(C, self.psk, 3); h = H(h, t)
        unseal(k, 0, m[44:60], h)
        tx, rx = KDF(C, b"", 2)
        self.unanswered = 0
        first, took = not self.current, time.monotonic() - self.pending[4]
        self.current = self.sessions[idx] = Session(idx, m[4:8], tx, rx)
        while len(self.sessions) > 3:
            del self.sessions[next(iter(self.sessions))]
        self.pending, self.last_rx = None, time.monotonic()
        self.send(b"")                 # confirms the session to the peer
        if not first:
            log.debug("rekey OK")
            return self.ready.set()
        log.info("handshake in %.0f ms (attempt %d)", took * 1000, max(self.tries, 1))
        if self.fast and self.verify and self.pings > 0 and self.tries < self.fast[1]:
            self.checking = asyncio.get_running_loop().create_task(self.check())
        else:
            self.accept()

    def accept(self):
        self.tries = 0
        self.ready.set()
        log.info("connected")

    async def check(self):
        """Measure ping and loss INSIDE the tunnel before letting proxies use it."""
        times, lost = [], 0
        for _ in range(self.pings):
            ms = await self.verify(max(self.max_ping * 2, 500) / 1000)
            if ms is None: lost += 1
            else: times.append(ms)
            if lost > self.max_loss: break
            await asyncio.sleep(0.05)
        ping = sorted(times)[len(times) // 2] if times else None
        shown = "-" if ping is None else f"{ping:.0f} ms"
        if ping is not None and ping <= self.max_ping and lost <= self.max_loss:
            log.info("check passed: ping %s, lost %d", shown, lost)
            self.accept()
        else:
            log.info("check failed: ping %s, lost %d -> retry", shown, lost)
            self.current = self.pending = None       # timers() starts a new attempt

    def on_data(self, m):
        s = self.sessions.get(m[4:8])
        if not s:
            return
        n = struct.unpack("<Q", m[8:16])[0]
        if not s.fresh(n):
            return
        pkt = unseal(s.rx, n, m[16:])
        s.mark(n); self.last_rx = time.monotonic()
        if pkt:
            self.on_packet(pkt)

    def send(self, packet):
        s = self.current
        if not s or time.monotonic() - s.born > 180:
            return
        packet += bytes(-len(packet) % 16)
        self.raw_send(self.noise.header(4) + s.remote + struct.pack("<Q", s.counter)
                      + seal(s.tx, s.counter, packet), 4)
        s.counter += 1

    async def timers(self):
        while True:
            now = time.monotonic()
            s = self.current
            if s and now - s.born > 180:        # session is dead: start over
                self.current = s = None
                self.ready.clear()
            need = (not s or now - s.born > 120
                    or (now - self.last_rx > 15 and self.last_tx - self.last_rx > 10))
            # fastconnect applies only while there is no session; a live one is never dropped
            picky = bool(self.fast) and not s and self.tries < self.fast[1]
            wait = self.fast[0] if picky else 5
            if need and (not self.pending or now - self.pending[4] >= wait):
                if picky and self.pending:
                    log.info("attempt %d: no reply in %.0f ms", self.tries, wait * 1000)
                try:
                    if picky:
                        self.tries += 1
                        if self.tries > 1:       # new source port for every attempt
                            self.udp.close()
                            await self.open_socket()
                    self.handshake()
                except Exception as ex: log.error("handshake: %r", ex)
            if s and self.keepalive and now - self.last_tx > self.keepalive:
                self.send(b"")
            await asyncio.sleep(0.05)

# ---------- userspace IP / TCP / UDP ----------
def checksum(d):
    if len(d) % 2: d += b"\0"
    s = int.from_bytes(d, "big")          # ones' complement sum == value mod 0xFFFF
    return (0xFFFF - (s % 0xFFFF or 0xFFFF)) if s else 0xFFFF

MOD = 1 << 32
def diff(a, b): return ((a - b + (MOD >> 1)) % MOD) - (MOD >> 1)

class TCP:
    FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
    RXMAX, TXMAX, CWMAX = 1 << 20, 1 << 21, 1 << 22

    def __init__(self, st, dst, port, lport):
        self.st, self.dst, self.port, self.lport = st, dst, port, lport
        self.key = (dst, port, lport)
        self.mss = st.mtu - (60 if dst.version == 6 else 40)
        self.una = self.nxt = random.getrandbits(32)     # una = first unacked byte
        self.rcv = 0
        self.tx, self.rx, self.ooo = bytearray(), bytearray(), {}
        self.peer_wnd, self.peer_ws, self.cwnd, self.ssthresh = 65535, 0, 10 * self.mss, 1 << 20
        self.state, self.eof, self.closing, self.fin_sent, self.error = "syn", False, False, False, None
        self.rto, self.timer, self.retries, self.dups = 1.0, None, 0, 0
        self.event = asyncio.Event()
        # sender: SACK scoreboard, loss recovery, RTT estimate, CUBIC
        self.sacked, self.recover, self.all_lost = [], None, False
        self.rtx_ptr, self.rtx_out, self.rtx_time = 0, 0, 0.0
        self.srtt, self.rttvar, self.sample = None, 0.0, None
        self.w_max, self.epoch = 0, 0.0
        self.bbr = getattr(st, "cc", "bbr") == "bbr"
        self.min_rtt, self.bws, self.delivered, self.round = None, [], 0, time.monotonic()
        self.full_bw, self.flat = 0, 0

    def wake(self):
        self.event.set(); self.event = asyncio.Event()

    def segment(self, flags, seq, data=b""):
        opts = b""
        wnd = max(0, self.RXMAX - len(self.rx))
        if flags & self.SYN:
            opts = struct.pack("!BBHBBBBBBBB", 2, 4, self.mss, 1, 3, 3, 7, 1, 1, 4, 2)
            wnd = min(wnd, 65535)
        else:
            wnd >>= 7 if self.scaled else 0
            if self.ooo and self.sack and not data and flags == self.ACK:
                opts = self.sack_option()
        hdr = struct.pack("!HHIIBBHHH", self.lport, self.port, seq, self.rcv if flags & self.ACK else 0,
                          (5 + len(opts) // 4) << 4, flags, min(wnd, 65535), 0, 0) + opts
        self.st.send_ip(self.dst, 6, hdr + data, 16)

    scaled = sack = False
    last_ooo = 0
    unacked, ack_timer = 0, None

    def ack(self):
        if self.ack_timer: self.ack_timer.cancel()
        self.unacked, self.ack_timer = 0, None
        if self.state == "open": self.segment(self.ACK, self.nxt)

    def sack_option(self):
        blocks = []
        for start, end in sorted(((diff(k, self.rcv), diff(k, self.rcv) + len(v[0])) for k, v in self.ooo.items())):
            if blocks and start <= blocks[-1][1]: blocks[-1][1] = max(blocks[-1][1], end)
            else: blocks.append([start, end])
        last = diff(self.last_ooo, self.rcv)
        blocks.sort(key=lambda x: (not x[0] <= last < max(x[1], x[0] + 1), -x[1]))
        blocks = blocks[:4]
        return b"\x01\x01" + bytes([5, 2 + 8 * len(blocks)]) + b"".join(
            struct.pack("!II", (self.rcv + a) % MOD, (self.rcv + b) % MOD) for a, b in blocks)

    def arm(self, restart=False):
        if self.timer and not restart: return
        if self.timer: self.timer.cancel()
        self.timer = asyncio.get_running_loop().call_later(self.rto, self.timeout)

    def disarm(self):
        if self.timer: self.timer.cancel()
        self.timer = None

    def timeout(self):
        self.timer = None
        self.retries += 1
        if self.retries > 8:
            return self.abort("timeout")
        self.rto = min(self.rto * 2, 20)
        if self.state == "syn":
            self.segment(self.SYN, self.una); return self.arm()
        if not self.tx:
            if self.fin_sent:
                self.segment(self.ACK | self.FIN, (self.nxt - 1) % MOD); self.arm()
            return
        if self.peer_wnd == 0:                          # zero window probe
            self.segment(self.ACK, self.una, bytes(self.tx[:1]))
            if self.nxt == self.una: self.nxt = (self.una + 1) % MOD
            return self.arm()
        self.congestion(2 * self.mss)
        self.enter_recovery(all_lost=True)
        self.pump()
        self.arm()

    def rate_control(self, delivered):
        """BBR-like: window = 2 x (best delivery rate) x (lowest RTT); loss does not shrink it."""
        now = time.monotonic()
        self.delivered += delivered
        if self.flat < 6:                               # startup: keep doubling
            self.cwnd = min(self.cwnd + delivered, self.CWMAX)
        if self.srtt is None or now - self.round < max(self.srtt, 0.01):
            return
        self.bws = (self.bws + [self.delivered / (now - self.round)])[-10:]
        self.delivered, self.round = 0, now
        best = max(self.bws)
        if best > self.full_bw * 1.25: self.full_bw, self.flat = best, 0
        else: self.flat += 1
        if self.flat >= 6:
            self.cwnd = int(min(max(2.5 * best * self.min_rtt, 32 * self.mss), self.CWMAX))

    def congestion(self, cwnd=None):
        if self.bbr: return
        self.w_max, self.epoch = self.cwnd, time.monotonic()
        self.ssthresh = max(int(self.cwnd * 0.7), 4 * self.mss)
        self.cwnd = cwnd or self.ssthresh

    def enter_recovery(self, all_lost=False):
        self.recover, self.all_lost, self.sample = self.nxt, all_lost, None
        self.rtx_ptr, self.rtx_out = self.una, 0

    def retransmit(self, off, n):
        self.segment(self.ACK | self.PSH, (self.una + off) % MOD, bytes(self.tx[off:off + n]))
        self.rtx_ptr = (self.una + off + n) % MOD
        self.rtx_out += n

    def pump(self):
        if self.state != "open": return
        size, sent, burst = len(self.tx), min(diff(self.nxt, self.una), len(self.tx)), 0
        flight = sent - sum(diff(e, b) for b, e in self.sacked)
        if self.recover is not None:
            # everything unsacked below `high` is considered lost
            if self.all_lost: high = diff(self.recover, self.una)
            elif self.sacked: high = diff(self.sacked[-1][1], self.una)
            else: high = self.mss
            high = min(high, sent)
            now = time.monotonic()
            if self.rtx_out and now - self.rtx_time > 1.5 * (self.srtt or 0.5) + 0.05:
                self.rtx_ptr, self.rtx_out = self.una, 0        # a retransmission was lost too
            off = max(diff(self.rtx_ptr, self.una), 0)
            flight = sent - high + self.rtx_out
            for b, e in self.sacked + [(self.una + high, self.una + high)]:
                lo, hi = diff(b % MOD, self.una), diff(e % MOD, self.una)
                while off < min(lo, high) and flight < self.cwnd and burst < 64:
                    n = min(self.mss, lo - off, high - off)
                    if not self.rtx_out: self.rtx_time = now
                    self.retransmit(off, n)
                    off += n; flight += n; burst += 1
                off = max(off, hi)
        while burst < 64:
            off = diff(self.nxt, self.una)
            n = min(self.mss, size - off, self.peer_wnd - off, int(self.cwnd) - flight)
            if n <= 0 or (n < self.mss and n < size - off and flight): break
            self.segment(self.ACK | self.PSH, self.nxt, bytes(self.tx[off:off + n]))
            self.nxt = (self.nxt + n) % MOD
            flight += n; burst += 1
            if not self.sample: self.sample = (self.nxt, time.monotonic())
        if self.closing and not self.fin_sent and diff(self.nxt, self.una) == len(self.tx):
            self.segment(self.ACK | self.FIN, self.nxt)
            self.nxt = (self.nxt + 1) % MOD; self.fin_sent = True
        if self.tx or self.fin_sent: self.arm()

    def on_ack(self, ackno, wnd, opts, has_data):
        self.peer_wnd = wnd << self.peer_ws
        if wnd == 0: self.retries = 0
        acked = diff(ackno, self.una)
        if acked < 0 or diff(ackno, self.nxt) > 0:
            return
        before = sum(diff(e, b) for b, e in self.sacked)
        blocks = list(self.sacked)
        i = 0
        while i + 1 < len(opts) and opts[i] != 0:
            if opts[i] == 1: i += 1; continue
            length = opts[i + 1]
            if length < 2: break
            if opts[i] == 5:
                for j in range(i + 2, i + length - 7, 8):
                    blocks.append(struct.unpack("!II", opts[j:j + 8]))
            i += length
        merged = []
        for lo, hi in sorted((max(diff(b, ackno), 0), diff(e, ackno)) for b, e in blocks):
            if hi <= lo or hi > diff(self.nxt, ackno): continue
            if merged and lo <= merged[-1][1]: merged[-1][1] = max(merged[-1][1], hi)
            else: merged.append([lo, hi])
        self.sacked = [((ackno + lo) % MOD, (ackno + hi) % MOD) for lo, hi in merged]
        newly = max(sum(hi - lo for lo, hi in merged) - before, 0)
        self.rtx_out = max(self.rtx_out - newly - acked, 0)
        if newly or acked: self.rtx_time = time.monotonic()
        if acked:
            del self.tx[:min(acked, len(self.tx))]
            self.una, self.retries, self.dups = ackno, 0, 0
            if self.sample and diff(ackno, self.sample[0]) >= 0:
                r = time.monotonic() - self.sample[1]; self.sample = None
                self.min_rtt = r if self.min_rtt is None else min(self.min_rtt, r)
                if self.srtt is None: self.srtt, self.rttvar = r, r / 2
                else:
                    self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - r)
                    self.srtt = 0.875 * self.srtt + 0.125 * r
            if self.srtt is not None:
                self.rto = min(max(self.srtt + 4 * self.rttvar, 0.3), 20)
            if self.recover is not None and diff(ackno, self.recover) >= 0:
                self.recover = None
            if not self.bbr and (self.recover is None or self.all_lost):
                self.grow(acked)
            self.disarm()
            self.wake()
        elif not has_data and self.nxt != self.una:
            self.dups += 1
        if self.bbr and (newly or acked):
            # bytes SACKed earlier were already counted
            self.rate_control(max(acked + sum(hi - lo for lo, hi in merged) - before, 0))
        if self.recover is None and self.nxt != self.una and (
                self.dups >= 3 or sum(hi - lo for lo, hi in merged) >= 3 * self.mss):
            self.congestion()
            self.enter_recovery()

    def grow(self, acked):
        if self.cwnd < self.ssthresh:
            self.cwnd += acked
        else:
            w = self.w_max / self.mss
            t = time.monotonic() - self.epoch
            target = self.mss * (0.4 * (t - (w * 0.75) ** (1 / 3)) ** 3 + w)
            self.cwnd = max(self.cwnd + self.mss * self.mss // max(int(self.cwnd), 1),
                            min(int(target), self.cwnd + acked))
        self.cwnd = int(min(self.cwnd, self.CWMAX))

    def input(self, seg):
        seq, ackno, off, flags, wnd = struct.unpack("!IIBBH", seg[4:16])
        hlen = (off >> 4) * 4
        data = seg[hlen:]
        if flags & self.RST:
            return self.abort("connection reset")
        if self.state == "syn":
            if flags & (self.SYN | self.ACK) != (self.SYN | self.ACK) or ackno != (self.una + 1) % MOD:
                return
            opts, i = seg[20:hlen], 0
            while i < len(opts) and opts[i] != 0:
                if opts[i] == 1: i += 1; continue
                length = opts[i + 1] if i + 1 < len(opts) else 0
                if length < 2: break
                if opts[i] == 2: self.mss = min(self.mss, int.from_bytes(opts[i+2:i+4], "big"))
                if opts[i] == 4: self.sack = True
                if opts[i] == 3: self.peer_ws, self.scaled = opts[i+2], True
                i += length
            self.una = self.nxt = ackno
            self.rcv = (seq + 1) % MOD
            self.peer_wnd, self.state, self.retries, self.rto = wnd, "open", 0, 1.0
            self.disarm(); self.ack(); return self.wake()
        if flags & self.ACK:
            self.on_ack(ackno, wnd, seg[20:hlen], bool(data))
        if data or flags & self.FIN:
            d = diff(seq, self.rcv)
            urgent = d != 0 or bool(self.ooo) or bool(flags & self.FIN)
            if d > 0:
                if d < self.RXMAX and len(self.ooo) < 1024:
                    self.ooo[seq] = (data, flags & self.FIN)
                    self.last_ooo = seq
            else:
                self.consume(seq, data, flags & self.FIN)
                while True:
                    k = next((k for k in self.ooo if diff(k, self.rcv) <= 0), None)
                    if k is None: break
                    self.consume(k, *self.ooo.pop(k))
            self.unacked += 1
            if urgent or self.unacked >= 2: self.ack()
            elif not self.ack_timer:
                self.ack_timer = asyncio.get_running_loop().call_later(0.02, self.ack)
            self.wake()
        self.pump()
        if self.fin_sent and self.eof and self.una == self.nxt:
            self.drop()

    def consume(self, seq, data, fin):
        skip = diff(self.rcv, seq)
        if self.eof or skip > len(data): return
        new = data[skip:]
        if len(new) > self.RXMAX - len(self.rx): return
        self.rx += new; self.rcv = (self.rcv + len(new)) % MOD
        if fin: self.rcv = (self.rcv + 1) % MOD; self.eof = True

    def drop(self):
        self.disarm(); self.state, self.eof = "closed", True; self.st.tcp.pop(self.key, None); self.wake()

    def abort(self, why):
        log.info("tcp %s:%s %s", self.dst, self.port, why)
        self.error = why; self.eof = True; self.drop()

    async def connect(self):
        self.segment(self.SYN, self.una); self.arm()
        while self.state == "syn":
            await self.event.wait()
        if self.error: raise ConnectionError(self.error)

    async def read(self, n=65536):
        while not self.rx and not self.eof:
            await self.event.wait()
        full = self.RXMAX - len(self.rx) < self.RXMAX // 2
        out = bytes(self.rx[:n]); del self.rx[:n]
        if full and self.state == "open": self.ack()     # window update
        if not out and self.error: raise ConnectionError(self.error)
        return out

    async def write(self, data):
        if self.state != "open" or self.closing: raise ConnectionError(self.error or "closed")
        self.tx += data; self.pump()
        while len(self.tx) > self.TXMAX and self.state == "open":
            await self.event.wait()

    def close(self):
        if self.state == "syn": return self.drop()
        if self.state == "open" and not self.closing:
            self.closing = True; self.pump()
            self.reap(self.rcv)

    def reap(self, last_rcv):
        if self.state != "open": return
        def check():
            if self.rcv == last_rcv: self.abort("closed: idle after half-close")
            else: self.reap(self.rcv)
        asyncio.get_running_loop().call_later(60, check)

class Stack:
    def __init__(self, cfg):
        self.mtu, self.dns_server = cfg.get("mtu", 1280), ipaddress.ip_address(cfg.get("dns", "1.1.1.1"))
        self.cc = cfg.get("upload_cc", "bbr")
        if self.cc not in ("bbr", "cubic"):
            raise SystemExit('upload_cc must be "bbr" or "cubic"')
        self.addr = {i.version: i.ip for i in map(ipaddress.ip_interface, cfg["address"])}
        self.tcp, self.udp, self.cache, self.lookups = {}, {}, {}, {}
        if cfg.get("protocol") == "masque":
            from masque import Masque
            self.wg = Masque(cfg, self.input)
        else:
            self.wg = WireGuard(cfg, self.input)
            self.wg.verify = self.ping

    def port(self):
        used = {k[2] for k in self.tcp} | set(self.udp)
        while (p := random.randint(20000, 60000)) in used: pass
        return p

    def send_ip(self, dst, proto, payload, csum_at):
        src = self.addr[dst.version]
        n = len(payload)
        pseudo = src.packed + dst.packed + (struct.pack("!BBH", 0, proto, n) if dst.version == 4
                                             else struct.pack("!I3xB", n, proto))
        c = checksum(pseudo + payload) or 0xFFFF
        payload = payload[:csum_at] + struct.pack("!H", c) + payload[csum_at + 2:]
        if dst.version == 4:
            h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + n, 0, 0x4000, 64, proto, 0, src.packed, dst.packed)
            h = h[:10] + struct.pack("!H", checksum(h)) + h[12:]
        else:
            h = struct.pack("!IHBB16s16s", 6 << 28, n, proto, 64, src.packed, dst.packed)
        self.wg.send(h + payload)

    def input(self, p):
        if p[0] >> 4 == 4:
            ihl = (p[0] & 15) * 4
            proto, src, seg = p[9], p[12:16], p[ihl:int.from_bytes(p[2:4], "big")]
        else:
            proto, src, seg = p[6], p[8:24], p[40:40 + int.from_bytes(p[4:6], "big")]
        src = ipaddress.ip_address(src)
        if len(seg) < 8: return
        sport, dport = struct.unpack("!HH", seg[:4])
        if proto == 6 and len(seg) >= 20:
            conn = self.tcp.get((src, sport, dport))
            if conn: conn.input(seg)
        elif proto == 17 and src == self.dns_server and sport == 53:
            f = self.udp.get(dport)
            if f and not f.done(): f.set_result(seg[8:])

    async def query(self, name, qtype):
        tid = os.urandom(2)
        q = tid + struct.pack("!HHHHH", 0x100, 1, 0, 0, 0)
        q += b"".join(bytes([len(x)]) + x for x in name.rstrip(".").encode("idna").split(b".")) + b"\0"
        q += struct.pack("!HH", qtype, 1)
        for wait in (0.7, 1.0, 1.5, 2.0):
            port = self.port()
            f = self.udp[port] = asyncio.get_running_loop().create_future()
            self.send_ip(self.dns_server, 17, struct.pack("!HHHH", port, 53, 8 + len(q), 0) + q, 6)
            try:
                r = await asyncio.wait_for(f, wait)
            except asyncio.TimeoutError:
                continue
            finally:
                self.udp.pop(port, None)
            if r[:2] != tid: continue
            i = len(q)
            for _ in range(int.from_bytes(r[6:8], "big")):
                while r[i] and r[i] < 0xC0: i += r[i] + 1
                i += 2 if r[i] >= 0xC0 else 1
                typ, _, ttl, n = struct.unpack("!HHIH", r[i:i + 10]); i += 10
                if typ == qtype:
                    return ipaddress.ip_address(r[i:i + n]), ttl
                i += n
            break
        return None

    async def ping(self, timeout):
        """One DNS round trip through the tunnel; milliseconds, or None if lost."""
        port = self.port()
        f = self.udp[port] = asyncio.get_running_loop().create_future()
        q = os.urandom(2) + struct.pack("!HHHHH", 0x100, 1, 0, 0, 0) + b"\x0acloudflare\x03com\0\0\x01\0\x01"
        start = time.monotonic()
        try:
            self.send_ip(self.dns_server, 17, struct.pack("!HHHH", port, 53, 8 + len(q), 0) + q, 6)
            await asyncio.wait_for(f, timeout)
            return (time.monotonic() - start) * 1000
        except asyncio.TimeoutError:
            return None
        finally:
            self.udp.pop(port, None)

    async def resolve(self, host):
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            pass
        hit = self.cache.get(host)
        if hit and hit[1] > time.monotonic(): return hit[0]
        task = self.lookups.get(host)
        if not task:                      # parallel connections share one lookup
            task = self.lookups[host] = asyncio.create_task(self.lookup(host))
            task.add_done_callback(lambda t: (self.lookups.pop(host, None), t.cancelled() or t.exception()))
        try:
            return await asyncio.shield(task)
        except ConnectionError:
            if hit: return hit[0]
            raise

    async def lookup(self, host):
        for ver, qtype in ((4, 1), (6, 28)):
            if ver in self.addr and (r := await self.query(host, qtype)):
                self.cache[host] = (r[0], time.monotonic() + min(max(r[1], 30), 600))
                return r[0]
        raise ConnectionError(f"cannot resolve {host}")

    async def open(self, host, port):
        await asyncio.wait_for(self.wg.ready.wait(), 15)
        ip = await self.resolve(host)
        if ip.version not in self.addr: raise ConnectionError("no tunnel address for this family")
        for attempt, limit in enumerate((3.5, 5, 8), 1):
            c = TCP(self, ip, port, self.port())
            self.tcp[c.key] = c
            try:
                await asyncio.wait_for(c.connect(), limit)
                return c
            except asyncio.TimeoutError:
                c.drop()
                log.info("connect %s:%s: no answer (attempt %d)", host, port, attempt)
            except BaseException:
                c.drop(); raise
        raise ConnectionError(f"connect to {host}:{port} timed out")

# ---------- proxies ----------
async def relay(reader, writer, conn):
    async def up():
        while d := await reader.read(65536):
            await conn.write(d)
        conn.close()
    async def down():
        while d := await conn.read():
            writer.write(d); await writer.drain()
        if writer.can_write_eof(): writer.write_eof()
    tasks = [asyncio.create_task(up()), asyncio.create_task(down())]
    try:
        await asyncio.gather(*tasks)
    finally:
        for t in tasks: t.cancel()

async def socks5(stack, r, w):
    ver, n = await r.readexactly(2)
    await r.readexactly(n)
    if ver != 5: return
    w.write(b"\x05\x00")
    _, cmd, _, atyp = await r.readexactly(4)
    if atyp == 1: host = str(ipaddress.ip_address(await r.readexactly(4)))
    elif atyp == 4: host = str(ipaddress.ip_address(await r.readexactly(16)))
    elif atyp == 3: host = (await r.readexactly((await r.readexactly(1))[0])).decode()
    else: return
    port = int.from_bytes(await r.readexactly(2), "big")
    reply = lambda code: w.write(bytes([5, code, 0, 1]) + bytes(6))
    if cmd != 1: return reply(7)
    try:
        conn = await stack.open(host, port)
    except Exception:
        reply(4); raise
    reply(0)
    try: await relay(r, w, conn)
    finally: conn.close()

async def http_proxy(stack, r, w):
    head = (await r.readuntil(b"\r\n\r\n")).decode("latin1").split("\r\n")
    method, target, version = head[0].split(" ", 2)
    if method == "CONNECT":
        host, port = hostport(target)
    else:
        u = urlsplit(target)
        if u.scheme != "http" or not u.hostname: return
        host, port = u.hostname, u.port or 80
    try:
        conn = await stack.open(host, port)
    except Exception:
        w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); raise
    try:
        if method == "CONNECT":
            w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            keep = [x for x in head[1:] if x and not x.lower().startswith(("proxy-", "connection:"))]
            await conn.write("\r\n".join([f"{method} {path} {version}", *keep,
                                          "Connection: close", "", ""]).encode("latin1"))
        await relay(r, w, conn)
    finally:
        conn.close()

CLIENTS = set()

async def serve(stack, handler, listen):
    async def client(r, w):
        task = asyncio.current_task()
        CLIENTS.add(task); task.add_done_callback(CLIENTS.discard)
        try: await handler(stack, r, w)
        except Exception as ex: log.info("client error: %r", ex) if not isinstance(ex, asyncio.IncompleteReadError) else None
        finally: w.close()
    host, port = hostport(listen)
    return await asyncio.start_server(client, host, port)

def load_config(cfg):
    """Accepts the flat format, or an Xray-style "outbounds" list with a masque entry."""
    if "outbounds" not in cfg:
        return cfg
    o = next(o for o in cfg["outbounds"] if o.get("protocol") == "masque")
    st, ss = o["settings"], o.get("streamSettings", {})
    if "h2" not in ss.get("tlsSettings", {}).get("alpn", ["h2"]):
        raise SystemExit("only MASQUE over HTTP/2 (alpn h2) is supported")
    warp = ss["masqueSettings"]["warp"]
    host = f"[{st['address']}]" if ":" in st["address"] else st["address"]
    return {"socks5": "127.0.0.1:1080", "http": "127.0.0.1:8080", **cfg.get("local", {}),
            "protocol": "masque", "endpoint": f"{host}:{st['port']}",
            "private_key": warp["privateKey"], "peer_public_key": warp["publicKey"],
            "address": warp["address"], "mtu": warp.get("mtu", 1280),
            "sni": ss.get("tlsSettings", {}).get("serverName", "")}

async def main(path):
    with open(path) as f:
        cfg = load_config(json.load(f))
    stack = Stack(cfg)
    noise = getattr(stack.wg, "noise", None)
    log.info("mode: %s", "MASQUE" if not noise else "AmneziaWG" if noise.enabled else "plain WireGuard")
    await stack.wg.start(cfg["endpoint"])
    servers = [await serve(stack, h, cfg[k]) for k, h in (("socks5", socks5), ("http", http_proxy)) if cfg.get(k)]
    log.info("SOCKS5 %s | HTTP %s", cfg.get("socks5"), cfg.get("http"))
    await asyncio.gather(*(s.serve_forever() for s in servers))

if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG if "-v" in sys.argv else logging.INFO,
                        format="%(asctime)s %(message)s")
    args = [a for a in sys.argv[1:] if a != "-v"]
    try: asyncio.run(main(args[0] if args else "config.json"))
    except KeyboardInterrupt: pass
