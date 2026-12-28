import sys,os,asyncio,random,struct,base64,hashlib,time,logging,json
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','reference')); sys.dont_write_bytecode=True
import wgcore as W
from wgcore import *
logging.disable(logging.CRITICAL)
res=bytes([84,215,129]); N=int(os.environ.get("N","4000000"))
raw=lambda k:k.private_bytes(ser.Encoding.Raw,ser.PrivateFormat.Raw,ser.NoEncryption())
blob=os.urandom(N)
class Server(asyncio.DatagramProtocol):
    def __init__(s,loss,delay):
        s.cli,s.srv=X25519PrivateKey.generate(),X25519PrivateKey.generate()
        s.loss,s.delay,s.tx,s.count,s.conns,s.addr=loss,delay,None,0,{},None
        s.mtu,s.cc=1280,"bbr"; s.tcp={}
    def connection_made(s,t):
        s.t=t
        if os.environ.get("BIG"): t.get_extra_info("socket").setsockopt(__import__("socket").SOL_SOCKET,__import__("socket").SO_RCVBUF,7<<20)
    def out(s,msg,a):
        if random.random()<s.loss: return
        asyncio.get_running_loop().call_later(s.delay,s.t.sendto,msg,a)
    def datagram_received(s,d,a):
        if d[:4]==b"\x01"+res and len(d)==148: return s.hello(d,a)
        if d[:4]==b"\x04"+res and s.tx:
            if random.random()<s.loss: return
            asyncio.get_running_loop().call_later(s.delay,s.data,d,a)
    def hello(s,d,a):
        m=b"\x01\0\0\0"+d[4:]; srv=s.srv
        C=H(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"); h=H(H(C,b"WireGuard v1 zx2c4 Jason@zx2c4.com"),pub(srv))
        ep=m[8:40]; C=KDF(C,ep,1)[0]; h=H(h,ep); C,k=KDF(C,dh(srv,ep),2)
        st=unseal(k,0,m[40:88],h); h=H(h,m[40:88]); C,k=KDF(C,dh(srv,st),2); h=H(h,m[88:116])
        e=X25519PrivateKey.generate(); er=pub(e); C=KDF(C,er,1)[0]; h=H(h,er)
        C=KDF(C,dh(e,ep),1)[0]; C=KDF(C,dh(e,st),1)[0]; C,t,k=KDF(C,bytes(32),3); h=H(h,t)
        s.rx,s.tx=KDF(C,b"",2); s.idx=m[4:8]; s.addr=a; s.count=0
        s.t.sendto(b"\x02"+res+b"SRV1"+m[4:8]+er+seal(k,0,b"",h)+bytes(32),a)
    def ip_out(s,pkt):
        pkt+=bytes(-len(pkt)%16)
        s.out(b"\x04"+res+s.idx+struct.pack("<Q",s.count)+seal(s.tx,s.count,pkt),s.addr); s.count+=1
    def send_ip(s,dst,proto,payload,at):
        src=s.local; pseudo=src+dst.packed+struct.pack("!BBH",0,proto,len(payload))
        c=checksum(pseudo+payload) or 0xFFFF
        payload=payload[:at]+struct.pack("!H",c)+payload[at+2:]
        h=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(payload),0,0x4000,64,proto,0,src,dst.packed)
        s.ip_out(h[:10]+struct.pack("!H",checksum(h))+h[12:]+payload)
    def data(s,d,a):
        n=struct.unpack("<Q",d[8:16])[0]; p=unseal(s.rx,n,d[16:])
        if not p: return
        p=p[:int.from_bytes(p[2:4],"big")]; assert checksum(p[:20])==0
        src,dst,seg=p[12:16],p[16:20],p[20:]
        assert checksum(src+dst+struct.pack("!BBH",0,p[9],len(seg))+seg)==0,"bad l4 checksum"
        sport,dport=struct.unpack("!HH",seg[:4]); s.local=dst; client=ipaddress.ip_address(src)
        if p[9]==17:
            q=seg[8:]
            if dport==53:
                q=q[:2]+b"\x81\x80\0\x01\0\x01\0\0\0\0"+q[12:]+b"\xc0\x0c\0\x01\0\x01"+struct.pack("!IH",60,4)+bytes([10,9,9,9])
            s.send_ip(client,17,struct.pack("!HHHH",dport,sport,8+len(q),0)+q,6); return
        key=(src,sport,dport); c=s.conns.get(key)
        if seg[13]&2:
            if not c:
                c=s.conns[key]=TCP(s,client,sport,dport)
                c.rcv=(int.from_bytes(seg[4:8],"big")+1)%MOD; c.peer_ws=7; c.scaled=c.sack=True; c.state="open"; c.isn=c.una
                c.nxt=c.una=(c.isn+1)%MOD; asyncio.create_task(s.serve(c))
            c.segment(TCP.SYN|TCP.ACK,c.isn); return
        if c and c.state=="open": c.input(seg)
    async def serve(s,c):
        got=bytearray()
        while len(got)<N:
            d=await c.read()
            if not d: return
            got+=d
        assert bytes(got)==blob,"upload corrupted"
        await c.write(b"K")
        await c.read(1)
        await c.write(blob); c.close()

