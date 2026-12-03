#!/usr/bin/env python3
"""Runs INSIDE the agent sandbox: exposes 127.0.0.1:<port> (loopback of the sandbox's own empty network namespace) and relays to the egress Unix socket."""
import socket, sys, threading

def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass

def main(port, sock):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", int(port))); ls.listen(16)
    while True:
        try:
            c, _ = ls.accept()
        except OSError:
            continue                                   # a failed accept (for example EMFILE or an aborted connection) must not stop the relay
        u = socket.socket(socket.AF_UNIX)
        try:
            u.settimeout(10); u.connect(sock); u.settimeout(None)
        except OSError:
            for x in (c, u):                           # egress socket gone or busy: drop THIS connection, keep serving
                try: x.close()
                except OSError: pass
            continue
        threading.Thread(target=pipe, args=(c, u), daemon=True).start(); threading.Thread(target=pipe, args=(u, c), daemon=True).start()

if __name__ == "__main__":
    main(*sys.argv[1:3])
