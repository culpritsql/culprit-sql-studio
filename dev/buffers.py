#!/usr/bin/env python3
"""How much can a server in a container send to a client that took one row and then stopped, through a port that Docker publishes?

The live tests count on a request that waits for its client. If everything fits into the buffers on the way, nobody waits."""
import socket, subprocess, sys, time, uuid
SERVER = r"""
import select, socket, time
s = socket.create_server(("0.0.0.0", 9000)); print("ready", flush=True)
while True:
    c, _ = s.accept(); c.setblocking(False)
    sent, block, began, seen = 0, b"R" * 4096, time.monotonic(), []
    while time.monotonic() - began < 15 and sent < 400 << 20:
        if len(seen) < 6 and time.monotonic() - began > (0.5, 1, 2, 5, 10, 14)[len(seen)]: seen.append(round(sent / 1e6, 1))
        select.select([], [c], [], 0.05)
        try: sent += c.send(block)
        except BlockingIOError: time.sleep(0.01)
    print("sent", *seen, flush=True); c.close()
"""
for name in ("net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem", "net.core.rmem_max", "net.core.wmem_max", "kernel.osrelease"):
    print(name, open("/proc/sys/" + name.replace(".", "/")).read().split(), flush=True)
name = "buffers-" + uuid.uuid4().hex[:8]
def run(*a):
    r = subprocess.run(["docker", *a], capture_output=True, text=True, timeout=60)
    if r.returncode: sys.exit(f"docker {a[0]}: {r.stderr[-400:]}")
    return r.stdout
run("run", "-d", "--name", name, "-p", "127.0.0.1::9000", "python:3-alpine", "python", "-u", "-c", SERVER)
try:
    port = int(run("port", name, "9000").split(":")[-1])
    while "ready" not in run("logs", name): time.sleep(0.2)
    inside = run("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).strip()
    seen = 0
    for way, address in [("published port", ("127.0.0.1", port))] * 4 + [("container address", (inside, 9000))] * 1:
        print("connects to the", way, flush=True)
        with socket.create_connection(address, 10) as client:
            got, until = 0, time.monotonic() + 40
            while got < 70_000: got += len(client.recv(4096))
            while True:
                if time.monotonic() > until: sys.exit("no answer. The server says: " + run("logs", name)[-600:] + subprocess.run(["docker", "logs", name], capture_output=True, text=True).stderr[-600:])
                sent = [l[5:] for l in run("logs", name).splitlines() if l.startswith("sent")]
                if len(sent) > seen: break
                time.sleep(0.3)
        seen = len(sent); print(f"MB after 0.5, 1, 2, 5, 10 and 14 s through the {way}: {sent[-1]}", flush=True)
finally:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
