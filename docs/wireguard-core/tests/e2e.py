import sys,os,asyncio,struct,base64,time
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); sys.dont_write_bytecode=True
import fake_server as B
from fake_server import *
B.N=N=300000; B.blob=blob=os.urandom(N)
S1,S2,S4,H1,H2,H4=23,31,7,1111111,2222222,4444444
class Am(B.Server):
    hs=0; junk=0
    def connection_made(s,t):
        s.t=t; t.get_extra_info("socket").setsockopt(__import__("socket").SOL_SOCKET,__import__("socket").SO_RCVBUF,7<<20)
    def datagram_received(s,d,a):
        if len(d)==S1+148 and d[S1:S1+4]==struct.pack("<I",H1):
            s.hs+=1; return s.hello2(d[S1:],a)
        if len(d)>=S4+32 and d[S4:S4+4]==struct.pack("<I",H4) and s.tx:
            try: s.data(d[S4:],a)
            except Exception as e: pass
            return
        s.junk+=1
    def hello2(s,m,a):
        srv=s.srv
        C=H(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"); h=H(H(C,b"WireGuard v1 zx2c4 Jason@zx2c4.com"),pub(srv))
        assert m[116:132]==__import__("hashlib").blake2s(m[:116],key=H(b"mac1----",pub(srv)),digest_size=16).digest(),"mac1"
        ep=m[8:40]; C=KDF(C,ep,1)[0]; h=H(h,ep); C,k=KDF(C,dh(srv,ep),2)
        st=unseal(k,0,m[40:88],h); h=H(h,m[40:88]); C,k=KDF(C,dh(srv,st),2); h=H(h,m[88:116])
        e=X25519PrivateKey.generate(); er=pub(e); C=KDF(C,er,1)[0]; h=H(h,er)
        C=KDF(C,dh(e,ep),1)[0]; C=KDF(C,dh(e,st),1)[0]; C,t,k=KDF(C,bytes(32),3); h=H(h,t)
        s.rx,s.tx=KDF(C,b"",2); s.idx=m[4:8]; s.addr=a; s.count=0
        s.t.sendto(os.urandom(S2)+struct.pack("<I",H2)+b"SRV1"+m[4:8]+er+seal(k,0,b"",h)+bytes(32),a)
    def ip_out(s,pkt):
        pkt+=bytes(-len(pkt)%16)
        s.out(os.urandom(S4)+struct.pack("<I",H4)+s.idx+struct.pack("<Q",s.count)+seal(s.tx,s.count,pkt),s.addr); s.count+=1
    async def serve(s,c):
        while True:
            got=bytearray()
            while len(got)<N:
                d=await c.read()
                if not d: return
                got+=d
            assert bytes(got)==blob; await c.write(b"K"); await c.read(1); await c.write(blob)

async def socks(port,user,pw):
    r,w=await asyncio.open_connection("127.0.0.1",port)
    w.write(b"\x05\x01\x02"); assert await r.readexactly(2)==b"\x05\x02"
    w.write(bytes([1,len(user)])+user.encode()+bytes([len(pw)])+pw.encode()); return r,w,await r.readexactly(2)

async def transfer(r,w):
    w.write(blob); await r.readexactly(1); w.write(b"G"); assert await r.readexactly(N)==blob

async def main():
    loop=asyncio.get_running_loop()
    t,s=await loop.create_datagram_endpoint(lambda:Am(0.01,0.02),local_addr=("127.0.0.1",0))
    k=lambda x:base64.b64encode(x).decode()
    opts=f"s1={S1}&s2={S2}&s4={S4}&h1={H1}&h2={H2}&h4={H4}&i1=<b 0xc0ff><r 8><t>&decoy=0"
    p=await asyncio.create_subprocess_exec("java","-cp",os.environ["CORE_CP"],"RunKt",k(raw(s.cli)),k(pub(s.srv)),
        str(t.get_extra_info("sockname")[1]),opts,stdin=-1,stdout=-1)
    port,user,pw=(await p.stdout.readline()).decode().split(); port=int(port)
    r,w,st=await socks(port,user,"wrong"); assert st!=b"\x01\x00"; print("wrong password rejected"); w.close()
    r0,w0=await asyncio.open_connection("127.0.0.1",port); w0.write(b"\x05\x01\x00"); assert await r0.readexactly(2)==b"\x05\xff"; print("no-auth rejected")
    r,w,st=await socks(port,user,pw); assert st==b"\x01\x00"
    w.write(b"\x05\x01\x00\x03\x08test.lan"+struct.pack("!H",80)); assert (await r.readexactly(10))[1]==0
    await asyncio.wait_for(transfer(r,w),60); print("transfer ok with S1/S2/S4/H/I, domain resolved in tunnel")
    start=time.time(); first=s.hs
    while time.time()-start<float(os.environ.get("REKEY","135")):
        await asyncio.sleep(10); await asyncio.wait_for(transfer(r,w),60)
    print("handshakes before/after the rekey wait:",first,s.hs,"- same TCP connection survived rekey")
    p.stdin.write(b"\n"); print((await p.stdout.readline()).decode().strip())
    await asyncio.wait_for(p.wait(),15); print("exit",p.returncode)
asyncio.run(main())
