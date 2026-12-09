#!/usr/bin/env python3
"""Manual test listener for `proot --firewall=SOCKET`: asks y/n in the terminal for every connection attempt.

    python3 fw-listener.py /path/to/fw.sock          # session 1
    proot --firewall=/path/to/fw.sock -r ROOTFS ...  # session 2, then run: curl https://example.com

Answers: y = allow once, n = deny once, a = always allow this exe+ip:port, d = always deny it. Ctrl-C quits.
"""
import os, socket, sys

def unescape(s):
    out, i = bytearray(), 0
    b = s.encode()
    while i < len(b):
        if b[i:i+2] == b"\\x" and i + 3 < len(b) + 0:
            out.append(int(b[i+2:i+4], 16)); i += 4
        else:
            out.append(b[i]); i += 1
    return out.decode(errors="replace")

path = sys.argv[1]
if os.path.exists(path): os.unlink(path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(path); srv.listen(4)
rules = {}
tty = open("/dev/tty", "r+")
print("listening on", path)
while True:
    conn, _ = srv.accept()
    f = conn.makefile("rwb", buffering=0)
    for line in f:
        q = line.decode().rstrip("\n").split("\t")
        if len(q) != 9 or q[0] != "Q":
            f.write(b"D\n"); continue
        _, seq, op, pid, exe, cmd, fam, ip, port = q
        key = (exe, ip, port)
        if key in rules:
            f.write(rules[key]); continue
        tty.write(f"\n#{seq} {unescape(exe)} (pid {pid}) -> {ip}:{port}  [{op}, IPv{fam}]\n   cmd: {unescape(cmd)}\n   allow? [y/n/a/d] ")
        tty.flush()
        a = tty.readline().strip().lower()
        ans = b"A\n" if a in ("y", "a") else b"D\n"
        if a in ("a", "d"): rules[key] = ans
        f.write(ans)
