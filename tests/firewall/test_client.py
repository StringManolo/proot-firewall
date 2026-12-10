#!/usr/bin/env python3
"""Tests tools/kyanite-firewall.c against a mock of the app's command server (same wire protocol as FirewallCtl.kt)."""
import os, socket, struct, subprocess, sys, tempfile, threading

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "..", "tools", "kyanite-firewall.c")
tmp = tempfile.mkdtemp(prefix="kfw")
BIN = os.path.join(tmp, "kfw")
subprocess.check_call(["gcc", "-Wall", "-Wextra", "-O2", "-o", BIN, SRC])
SOCK = os.path.join(tmp, "s.sock")

def frame(t, data=b""):
    return t + struct.pack(">I", len(data)) + data

def unescape(s):
    out, i = "", 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out += {"n": "\n", "t": "\t", "\\": "\\"}.get(s[i + 1], s[i + 1]); i += 2
        else:
            out += s[i]; i += 1
    return out

seen = []
def handle(conn):
    f = conn.makefile("rb")
    line = f.readline().decode().rstrip("\n")
    args = [unescape(a) for a in line.split("\t")] if line else []
    seen.append(args)
    cmd = args[0] if args else ""
    if cmd == "echo":
        conn.sendall(frame(b"O", ("|".join(args[1:]) + "\n").encode()) + frame(b"X", b"0"))
    elif cmd == "big":
        conn.sendall(frame(b"O", b"x" * 300000) + frame(b"E", b"warn\n") + frame(b"X", b"0"))
    elif cmd == "import":
        conn.sendall(frame(b"I"))
        data = f.read()                       # until the client closes its side
        conn.sendall(frame(b"O", b"got %d bytes: " % len(data) + data[:20]) + frame(b"X", b"0"))
    elif cmd == "fail":
        conn.sendall(frame(b"E", b"nope\n") + frame(b"X", b"4"))
    elif cmd == "cut":
        conn.sendall(frame(b"O", b"partial"))   # closes without 'X'
    else:
        conn.sendall(frame(b"X", b"2"))
    conn.close()

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(SOCK); srv.listen(8)
def loop():
    while True:
        try: c, _ = srv.accept()
        except OSError: return
        threading.Thread(target=handle, args=(c,), daemon=True).start()
threading.Thread(target=loop, daemon=True).start()

env = dict(os.environ, KYANITE_FIREWALL_SOCK=SOCK)
def run(args, stdin=None):
    return subprocess.run([BIN] + args, input=stdin, capture_output=True, env=env, timeout=20)

ok = True
def check(name, cond):
    global ok
    print(("PASS " if cond else "FAIL ") + name); ok &= bool(cond)

r = run(["echo", "a b", "tab\there", "nl\nx", "back\\slash", ""])
check("args round trip (spaces, tab, newline, backslash, empty)", r.stdout == b"a b|tab\there|nl\nx|back\\slash|\n" and r.returncode == 0)
check("the server saw the exact arguments", seen[-1] == ["echo", "a b", "tab\there", "nl\nx", "back\\slash", ""])
r = run([])
check("no arguments: empty request, exit status from the app", r.returncode == 2)
r = run(["big"])
check("300 KB of stdout + stderr frames", len(r.stdout) == 300000 and r.stderr == b"warn\n" and r.returncode == 0)
r = run(["fail"])
check("exit status and stderr are passed on", r.returncode == 4 and r.stderr == b"nope\n")
r = run(["import"], stdin=b'{"groups":[]}' + b"y" * 50000)
check("stdin is sent only when the app asks for it", r.stdout.startswith(b"got 50013 bytes: {\"groups\":[]}") and r.returncode == 0)
r = subprocess.run([BIN, "import"], stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=20)
check("empty stdin is fine", r.stdout.startswith(b"got 0 bytes") and r.returncode == 0)
r = run(["cut"])
check("a connection cut before the exit status is an error, not a success", r.returncode == 1 and b"closed the connection" in r.stderr)
r = subprocess.run([BIN, "status"], capture_output=True, env=dict(os.environ, KYANITE_FIREWALL_SOCK=os.path.join(tmp, "nothing.sock")), timeout=20)
check("no server: clear message and exit 3", r.returncode == 3 and b"Settings > Firewall" in r.stderr)
sys.exit(0 if ok else 1)
