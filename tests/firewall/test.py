import os, socket, subprocess, tempfile, threading, time, sys
SOCK=os.path.join(tempfile.mkdtemp(prefix="fw"),"fw.sock")   # short path: sun_path is limited to 108 bytes
if os.path.exists(SOCK): os.unlink(SOCK)
srv=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(SOCK); srv.listen(4)
reqs=[]
hello=[]
conns=[]
state={"n":0}
def serve():
    while True:
        try: conn,_=srv.accept()
        except OSError: return
        conns.append(conn)
        f=conn.makefile("rwb", buffering=0)
        first=True
        while True:
            line=f.readline()
            if not line: break
            if line.startswith(b"H\t"):
                hello.append((len(reqs), line.decode().rstrip("\n"))); continue
            reqs.append(line.decode().rstrip("\n"))
            fields=reqs[-1].split("\t")
            ip,port,seq=fields[7],fields[8],fields[1].encode()
            n=len(reqs)
            if ip=="1.2.3.4" and port=="443": ans=b"D\t"+seq+b"\n"
            elif n==8: ans=b"X\t"+seq+b"\n"          # after_unknown_answer
            elif ip=="8.8.8.8" and port=="53": ans=b"R\t"+seq+b"\t127.0.0.1\t5353\n"
            elif ip=="2001:db8::53": ans=b"R\t"+seq+b"\t127.0.0.1\t5353\n"
            elif ip=="9.9.9.9": ans=b"R\t"+seq+b"\t::1\t5353\n"      # an IPv6 target for an IPv4 socket cannot work
            elif ip=="5.5.5.5": ans=b"A\n"                              # the old format, without a sequence number
            elif ip=="6.6.6.6": ans=b"A\t999999\n"                     # the answer to some other request
            else: ans=b"A\t"+seq+b"\n"
            conn.sendall(ans)
            if n==9:                         # after_server_drop: reply then close the connection
                conn.shutdown(socket.SHUT_RDWR); f.close(); conn.close(); break
t=threading.Thread(target=serve,daemon=True); t.start()
p=subprocess.Popen([os.path.join(os.path.dirname(os.path.abspath(__file__)),"harness"),SOCK],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
res={}
out=""
while True:
    l=p.stdout.readline()
    if not l: break
    out+=l
    l=l.strip()
    if l.startswith("RESULT"): _,k,v=l.split(); res[k]=int(v)
    if l=="READY_FOR_KILL":
        srv.close(); os.unlink(SOCK)          # the app disappears: all its connections close too
        for c in conns:
            try: c.shutdown(socket.SHUT_RDWR)
            except OSError: pass
        time.sleep(0.2)
        p.stdin.write("go\n"); p.stdin.flush()
p.wait(timeout=10); err=p.stderr.read()
ok=True
def check(name,cond):
    global ok; print(("PASS " if cond else "FAIL ")+name); ok&=bool(cond)
E=-111  # -ECONNREFUSED

check("connect allow -> 0",res["connect_allow"]==0)
check("connect deny -> -ECONNREFUSED",res["connect_deny"]==E)
check("connect v6 allowed",res["connect_v6"]==0)
check("AF_UNIX not asked, allowed",res["connect_unix"]==0)
check("short sockaddr not asked",res["connect_short"]==0)
check("unreadable sockaddr -> 0 (kernel gives EFAULT)",res["connect_efault"]==0)
check("sendto without address not asked",res["sendto_noaddr"]==0)
check("sendto with address allowed",res["sendto_addr"]==0)
check("sendmsg with name allowed",res["sendmsg"]==0)
check("sendmsg without name not asked",res["sendmsg_noname"]==0)
check("sendmmsg denied if one entry is denied",res["sendmmsg"]==E)
check("unknown answer -> deny",res["after_unknown_answer"]==E)
check("R on connect: allowed, sockaddr replaced by 127.0.0.1:5353 (len register updated)", res["redir_v4"]==0 and "REWRITE reg=SYSARG_2 size=16 fam=2 ip=127.0.0.1 port=5353" in out and "POKE reg=SYSARG_3 value=16" in out)
check("R for an IPv6 destination becomes ::ffff:127.0.0.1 (IPv6 socket)", res["redir_v6_gets_mapped_v4"]==0 and "size=28 fam=10 ip=::ffff:127.0.0.1 port=5353" in out and "POKE reg=SYSARG_3 value=28" in out)
check("R with an IPv6 address for an IPv4 socket is denied", res["redir_v4_to_v6_denied"]==E)
check("R on sendto rewrites the sendto registers (arg 5/6)", res["redir_sendto"]==0 and "REWRITE reg=SYSARG_5 size=16 fam=2 ip=127.0.0.1 port=5353" in out and "POKE reg=SYSARG_6 value=16" in out)
check("R on sendmsg is just an allow (no rewrite)", res["redir_sendmsg_is_allow"]==0 and out.count("REWRITE")==3)
check("bare A (no sequence number) still allows", res["legacy_bare_A"]==0)
check("an answer with the wrong sequence number is a deny", res["wrong_seq_denied"]==E)
check("reconnect after the app closed the connection",res["after_server_drop"]==0 and res["after_server_drop2"]==0)
check("app gone -> deny (fail closed), no hang",res["server_gone"]==E)
check("other syscalls untouched",res["other_sysnum"]==0)
check("warning printed when app unreachable","can't reach" in err)
# request content
r=[x.split("\t") for x in reqs]
check("request format Q/seq/op/pid/exe/cmdline/fam/ip/port", r[0][0]=="Q" and r[0][1]=="1" and r[0][2]=="connect" and r[0][6]=="4" and r[0][7]=="93.184.216.34" and r[0][8]=="80")
check("exe escaped (tab/newline -> \\x09 \\x0a)", r[0][4]=="/usr/bin/cu\\x09rl\\x0a")
v6=[x for x in r if x[6]=="6"]
check("ipv6 request", v6 and v6[0][7]=="2001:db8::1" and v6[0][8]=="53")
ops=[x[2] for x in r]
check("sendmmsg asked entries 1 and 2 only (3rd skipped after deny)", ops.count("sendmmsg")==2)
check("every connection starts with H<tab>2 before any request", hello and hello[0]==(0,"H\t2") and all(v=="H\t2" for _,v in hello))
check("a reconnection says hello again", len(hello)>=2)
check("seq increments", [int(x[1]) for x in r]==list(range(1,len(r)+1)))
check("every request has 9 fields", all(len(x)==9 for x in r))
print("requests:",len(reqs)); sys.exit(0 if ok else 1)
