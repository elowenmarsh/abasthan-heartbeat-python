#!/usr/bin/env python3
"""Dual-account SIP UA: Sonetel + Zadarma REGISTER (digest) + answer INVITE only.
No relay/forward/outbound. Passwords via env or mesh key-pull (memory only); never logged. Stdlib only.
Env: SONETEL_PASSWORD=... ZADARMA_PASSWORD=... PUBLIC_IP=<egress>
Optional: SIP_PORT=5060 RTP_PORT=26177 (Zadarma +2) EXPIRES=300 STATUS_FILE=sip_status.json
Legacy SIP_PASSWORD still accepted for Sonetel.
"""
import os, socket, hashlib, re, time, json, uuid, struct, threading, urllib.request

PUBLIC=os.environ.get("PUBLIC_IP","113.21.79.23")
ACCOUNTS=[{"name":"sonetel","user":os.environ.get("SONETEL_USER","elow581381"),"domain":"sip.sonetel.com","password":os.environ.get("SONETEL_PASSWORD") or os.environ.get("SIP_PASSWORD",""),"rtp_offset":0},
{"name":"zadarma","user":os.environ.get("ZADARMA_USER","798239"),"domain":"sip.zadarma.com","password":os.environ.get("ZADARMA_PASSWORD",""),"rtp_offset":2}]
SIP_PORT=int(os.environ.get("SIP_PORT","5060")); RTP_PORT=int(os.environ.get("RTP_PORT","26177"))
EXPIRES=int(os.environ.get("EXPIRES","300")); STATUS=os.environ.get("STATUS_FILE","sip_status.json")
state={a["name"]:{"registered":False,"last_code":None,"calls":0,"last_call":None,"rtp_recv":0,"secret":"env" if a["password"] else "none","variant":0,"seq":[],"probe_done":False,"locked_variant":None} for a in ACCOUNTS}
state["updated"]=None
_lock=threading.Lock()
def save():
  with _lock:
    state["updated"]=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())
    try:
        with open(STATUS,"w") as f: json.dump(state,f)
    except Exception: pass
def md5(s): return hashlib.md5(s.encode()).hexdigest()
def parse(msg):
    head,_,body=msg.partition("\r\n\r\n"); lines=head.split("\r\n"); h={}
    for l in lines[1:]:
        if ":" in l:
            k,v=l.split(":",1); h.setdefault(k.strip().lower(),[]).append(v.strip())
    return lines[0],h,body
def hdr(h,k,d=""): return h.get(k,[d])[0]

MESH_TOKEN=os.environ.get("MESH_TOKEN","")
KEY_PULL_BASES=[b.strip() for b in os.environ.get("SIP_KEY_PULL_BASES","http://127.0.0.1:"+os.environ.get("PORT","8000")).split(",") if b.strip()]
KEY_PULL_ACCOUNTS=set(os.environ.get("SIP_KEY_PULL_ACCOUNTS","sonetel").split(","))
def fetch_secret(name):
    """Poll mesh key-pull (memory-only intake) until bucket marker sip-<name> arrives."""
    while True:
        for base in KEY_PULL_BASES:
            try:
                req=urllib.request.Request(base+"/key-pull?k="+MESH_TOKEN+"&node=abasthan-sip",
                    headers={"User-Agent":"Mozilla/5.0"})
                d=json.loads(urllib.request.urlopen(req,timeout=15).read())
                if d.get("bucket")=="sip-"+name and d.get("sk"):
                    print(name,"secret via key-pull",flush=True); return d["sk"]
            except Exception:
                pass
        state[name]["secret"]="waiting-key-pull"; save(); time.sleep(45)

class UA:
    def __init__(self,acct):
        self.acct=acct; self.user=acct["user"]; self.domain=acct["domain"]; self.password=acct["password"]; self.rtp_port=RTP_PORT+acct["rtp_offset"]; self.st=state[acct["name"]]
        self.sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); self.sock.bind(("0.0.0.0",0))
        self.local_port=self.sock.getsockname()[1]; self.contact_port=self.local_port
        self.server=socket.gethostbyname(self.domain); self.cseq=1; self.call_id=uuid.uuid4().hex
        self.tag=uuid.uuid4().hex[:8]; self.nc=0; self.variant=0; self.probe_done=False; self.next_variant_at=0; self.auth_sent=False
        if acct["name"]=="sonetel":
            u=self.user
            self.variants=[{"aor":"elowenmarsh@muse.ai","ruri":"muse.ai","auth":"elow581381"},
{"aor":"elowenmarsh@muse.ai","ruri":"muse.ai","auth":"elow581381@sip.sonetel.com"},
{"aor":"elowenmarsh@muse.ai","ruri":"muse.ai","auth":"elowenmarsh@muse.ai"},
{"aor":"elow581381@sip.sonetel.com","ruri":"sip.sonetel.com","auth":"elow581381"}]
        else:
            self.variants=[{"aor":f"{self.user}@{self.domain}","ruri":self.domain,"auth":self.user}]
    def via(self,branch): return f"Via: SIP/2.0/UDP {PUBLIC}:{self.contact_port};branch={branch};rport\r\n"
    def contact(self):
        aor=self.variants[self.variant]["aor"]
        return f"Contact: <sip:{aor.split(chr(64))[0]}@{PUBLIC}:{self.contact_port};transport=udp>;expires={EXPIRES}\r\n"
    def send(self,msg): self.sock.sendto(msg.encode(),(self.server,SIP_PORT))
    def register(self,auth=""):
        branch="z9hG4bK"+uuid.uuid4().hex[:12]
        v=self.variants[self.variant]; self.auth_sent=bool(auth)
        msg=(f"REGISTER sip:{v['ruri']} SIP/2.0\r\n"+self.via(branch)+
             f"Max-Forwards: 70\r\nTo: <sip:{v['aor']}>\r\nFrom: <sip:{v['aor']}>;tag={self.tag}\r\n"
             f"Call-ID: {self.call_id}\r\nCSeq: {self.cseq} REGISTER\r\n"+self.contact()+
             f"Expires: {EXPIRES}\r\nUser-Agent: mesh-sip-ua/2\r\n"+auth+"Content-Length: 0\r\n\r\n")
        self.cseq+=1; self.send(msg); return branch
    def auth_header(self,challenge):
        def g(k):
            m=re.search(k+r'="([^"]*)"',challenge); return m.group(1) if m else ""
        realm,nonce,qop_raw,opaque=g("realm"),g("nonce"),g("qop"),g("opaque")
        qop="auth" if "auth" in [x.strip() for x in qop_raw.split(",")] else ""
        v=self.variants[self.variant]; uri=f"sip:{v['ruri']}"; ha1=md5(f"{v['auth']}:{realm}:{self.password}"); ha2=md5(f"REGISTER:{uri}")
        if qop:
            self.nc+=1; nc=f"{self.nc:08x}"; cnonce=uuid.uuid4().hex[:8]
            resp=md5(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
            a=f'Authorization: Digest username="{v['auth']}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{resp}", algorithm=MD5, qop=auth, nc={nc}, cnonce="{cnonce}"'
        else:
            resp=md5(f"{ha1}:{nonce}:{ha2}")
            a=f'Authorization: Digest username="{v['auth']}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{resp}", algorithm=MD5'
        if opaque: a+=f', opaque="{opaque}"'
        return a+"\r\n"
    def respond(self,req_line,h,code,reason,extra="",body=""):
        to=hdr(h,"to")
        if "tag=" not in to: to+=f";tag={self.tag}"
        msg=(f"SIP/2.0 {code} {reason}\r\n"+ "".join(f"Via: {v}\r\n" for v in h.get("via",[]))+
             f"From: {hdr(h,'from')}\r\nTo: {to}\r\nCall-ID: {hdr(h,'call-id')}\r\nCSeq: {hdr(h,'cseq')}\r\n"
             f"Contact: <sip:{self.user}@{PUBLIC}:{self.contact_port};transport=udp>\r\n"+extra+
             f"Content-Length: {len(body.encode())}\r\n\r\n"+body)
        # reply to source recorded by caller via last_addr
        self.sock.sendto(msg.encode(),self.last_addr)
    def answer(self,h,body):
        # parse remote RTP
        ip,port,pt=PUBLIC,self.rtp_port,0
        for l in body.splitlines():
            if l.startswith("c=IN IP4 "): ip=l.split()[-1]
            if l.startswith("m=audio "):
                p=l.split(); port=int(p[1]); pts=[x for x in p[3:] if x in ("0","8")]
                pt=int(pts[0]) if pts else 0
        sdp=(f"v=0\r\no=ua 1 1 IN IP4 {PUBLIC}\r\ns=ua\r\nc=IN IP4 {PUBLIC}\r\nt=0 0\r\n"
             f"m=audio {self.rtp_port} RTP/AVP {pt} 101\r\na=rtpmap:{pt} {'PCMU' if pt==0 else 'PCMA'}/8000\r\n"
             "a=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\na=sendrecv\r\n")
        self.respond("",h,180,"Ringing")
        self.respond("",h,200,"OK","Content-Type: application/sdp\r\n",sdp)
        self.st["calls"]+=1; self.st["last_call"]=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()); save()
        threading.Thread(target=self.rtp_loop,args=(ip,port,pt),daemon=True).start()
    def rtp_loop(self,ip,port,pt):
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        try: s.bind(("0.0.0.0",self.rtp_port))
        except Exception: s.bind(("0.0.0.0",0))
        s.settimeout(0.02); seq=0; ts=0; ssrc=12345; end=time.time()+120; silence=b"\xff"*160 if pt==0 else b"\xd5"*160
        while time.time()<end:
            pkt=struct.pack("!BBHII",0x80,pt,seq&0xffff,ts&0xffffffff,ssrc)+silence
            try: s.sendto(pkt,(ip,port))
            except Exception: break
            seq+=1; ts+=160
            try:
                d,_=s.recvfrom(2048); self.st["rtp_recv"]+=1
                if self.st["rtp_recv"]%50==0: save()
            except socket.timeout: pass
            except Exception: break
            time.sleep(0.02)
        save(); s.close()
    def run(self):
        if not self.password: print(self.acct["name"],"password env empty, skip",flush=True); return
        self.register(); last_reg=time.time(); challenged=False
        self.sock.settimeout(5)
        while True:
            if self.auth_sent and not self.st["registered"] and time.time()-last_reg>180:
                self.auth_sent=False
                self.variant=(self.variant+1)%len(self.variants); self.st["variant"]=self.variant
                self.register(); last_reg=time.time(); save()
            if self.next_variant_at and time.time()>=self.next_variant_at:
                self.next_variant_at=0; challenged=False; self.register(); last_reg=time.time()
            elif not self.probe_done and time.time()-last_reg>EXPIRES-60:
                challenged=False; self.register(); last_reg=time.time()
            try: data,self.last_addr=self.sock.recvfrom(8192)
            except socket.timeout: continue
            msg=data.decode(errors="ignore"); line,h,body=parse(msg)
            if line.startswith("SIP/2.0"):
                code=int(line.split()[1]); self.st["last_code"]=code; self.st["variant"]=self.variant
                if "REGISTER" in hdr(h,"cseq"):
                    chal0=hdr(h,"www-authenticate") or hdr(h,"proxy-authenticate")
                    rm=re.search(r'realm="([^"]*)"',chal0)
                    qm=re.search(r'qop="([^"]*)"',chal0); am=re.search(r'algorithm=([^,\s]+)',chal0)
                    self.st["seq"]=(self.st.get("seq") or [])[-19:]+[{"variant":self.variant,"code":code,"reason":" ".join(line.split()[2:])[:60],"realm":rm.group(1) if rm else None,"qop":qm.group(1) if qm else None,"alg":am.group(1) if am else None,"auth_sent":self.auth_sent,"t":time.strftime("%H:%M:%SZ",time.gmtime())}]
                via=hdr(h,"via")
                m=re.search(r"rport=(\d+)",via)
                if m: self.contact_port=int(m.group(1))
                if code in (401,407) and not self.auth_sent:
                    chal=hdr(h,"www-authenticate") or hdr(h,"proxy-authenticate")
                    challenged=True; self.register(self.auth_header(chal)); last_reg=time.time()
                elif code==200 and "REGISTER" in hdr(h,"cseq"):
                    self.st["registered"]=True; self.st["locked_variant"]=self.variant; self.probe_done=False; save(); print("REGISTERED",self.acct["name"],"variant",self.variant,flush=True)
                elif "REGISTER" in hdr(h,"cseq") and code>=400:
                    self.st["registered"]=False
                    if code==403:
                        self.probe_done=True; self.st["probe_done"]=True; print("PROBE STOP 403 variant",self.variant,flush=True)
                    elif self.variant+1<len(self.variants):
                        self.variant+=1; self.st["variant"]=self.variant; self.next_variant_at=time.time()+30; print("PROBE next variant",self.variant,"in 30s after",code,flush=True)
                    else:
                        self.variant=0; self.st["variant"]=0; self.next_variant_at=time.time()+600; print("PROBE all variants failed last",code,"retry in 600s",flush=True)
                save(); continue
            method=line.split()[0]
            if method=="INVITE": self.answer(h,body)
            elif method=="OPTIONS": self.respond(line,h,200,"OK")
            elif method in ("ACK","BYE","CANCEL"):
                if method!="ACK": self.respond(line,h,200,"OK")
            else: self.respond(line,h,405,"Method Not Allowed")
def main():
    save()
    def _run(a):
        if not a["password"]:
            if a["name"] not in KEY_PULL_ACCOUNTS:
                print(a["name"],"no password, skip",flush=True); return
            a["password"]=fetch_secret(a["name"]); state[a["name"]]["secret"]="key-pull"; save()
        while True:
            try: UA(a).run()
            except Exception as e: print(a["name"],"ua error",type(e).__name__,flush=True); time.sleep(30)
    threads=[threading.Thread(target=_run,args=(a,),daemon=True) for a in ACCOUNTS]
    [t.start() for t in threads]
    while True: time.sleep(3600)
if __name__=="__main__":
    main()
