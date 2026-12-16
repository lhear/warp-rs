#!/usr/bin/env python3
"""Concurrent black-box stress and resource probe for the warp-rs mixed proxy.

Run this against a local instance in a trusted environment. The proxy has no
authentication; never expose it to an untrusted network. Requires only the
Python standard library.

Examples:
  python3 scripts/stress_proxy.py --proxy 127.0.0.1:1080 --http 1000 --socks 1000 --udp 100
  python3 scripts/stress_proxy.py --proxy 127.0.0.1:1080 --pid-file /run/warp-rs.pid
"""
import argparse
from collections import Counter
import concurrent.futures
import os
import random
import socket
import struct
import threading
import time
import urllib.parse


def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError("unexpected EOF")
        out.extend(chunk)
    return bytes(out)


def read_until_close_or_length(sock, limit=200_000):
    data = bytearray()
    while len(data) < limit:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data.extend(chunk)
        marker = data.find(b"\r\n\r\n")
        if marker >= 0:
            head = bytes(data[:marker]).lower()
            cl = None
            for line in head.split(b"\r\n"):
                if line.startswith(b"content-length:"):
                    try:
                        cl = int(line.split(b":", 1)[1].strip())
                    except ValueError:
                        cl = None
            if cl is not None and len(data) >= marker + 4 + cl:
                break
    return bytes(data)


def http_plain_once(proxy):
    stage = "connect"
    host, port = proxy
    s = socket.create_connection((host, port), timeout=8)
    s.settimeout(15)
    try:
        stage = "send"
        s.sendall(
            b"GET http://example.com/ HTTP/1.1\r\n"
            b"Host: example.com\r\nConnection: close\r\n\r\n"
        )
        stage = "recv"
        data = read_until_close_or_length(s)
        if b" 200 " not in data.split(b"\r\n", 1)[0] or b"Example Domain" not in data:
            raise AssertionError(
                f"bad HTTP proxy response at {stage} ({len(data)} bytes): {data[:220]!r}"
            )
    finally:
        s.close()


def _socks_greeting(s):
    s.sendall(b"\x05\x01\x00")
    reply = recv_exact(s, 2)
    if reply != b"\x05\x00":
        raise AssertionError(f"bad SOCKS5 auth reply {reply!r}")


def socks_connect_once(proxy, target_host="example.com", target_port=80):
    stage = "connect"
    host, port = proxy
    s = socket.create_connection((host, port), timeout=8)
    s.settimeout(15)
    try:
        stage = "greeting"
        _socks_greeting(s)
        h = target_host.encode("ascii")
        stage = "connect-request"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack("!H", target_port))
        stage = "connect-reply"
        head = recv_exact(s, 4)
        if head[1] != 0:
            raise AssertionError(f"SOCKS CONNECT failed: rep={head[1]}")
        if head[3] == 1:
            recv_exact(s, 6)
        elif head[3] == 4:
            recv_exact(s, 18)
        elif head[3] == 3:
            recv_exact(s, recv_exact(s, 1)[0] + 2)
        else:
            raise AssertionError(f"bad BND ATYP {head[3]}")
        stage = "target-request"
        s.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
        stage = "target-reply"
        data = read_until_close_or_length(s)
        if b" 200 " not in data.split(b"\r\n", 1)[0] or b"Example Domain" not in data:
            raise AssertionError(f"bad SOCKS target response ({len(data)} bytes): {data[:220]!r}")
    except Exception as err:
        raise AssertionError(f"socks stage={stage}: {err}") from err
    finally:
        s.close()


def _read_addr(data, offset):
    atyp = data[offset]
    offset += 1
    if atyp == 1:
        ip = socket.inet_ntop(socket.AF_INET, data[offset:offset + 4])
        offset += 4
    elif atyp == 4:
        ip = socket.inet_ntop(socket.AF_INET6, data[offset:offset + 16])
        offset += 16
    elif atyp == 3:
        ln = data[offset]
        offset += 1
        ip = data[offset:offset + ln].decode("ascii")
        offset += ln
    else:
        raise AssertionError(f"bad ATYP {atyp}")
    port = struct.unpack("!H", data[offset:offset + 2])[0]
    return ip, port, offset + 2


def _dns_query(name, qid):
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    return q + b"\x00" + struct.pack("!HH", 1, 1)


def udp_associate_once(proxy, name="one.one.one.one"):
    stage = "connect"
    host, port = proxy
    ctrl = socket.create_connection((host, port), timeout=8)
    ctrl.settimeout(12)
    udp = None
    try:
        stage = "greeting"
        _socks_greeting(ctrl)
        stage = "associate-request"
        ctrl.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)
        stage = "associate-reply"
        head = recv_exact(ctrl, 4)
        if head[1] != 0:
            raise AssertionError(f"UDP ASSOCIATE failed: rep={head[1]}")
        if head[3] == 1:
            tail = recv_exact(ctrl, 6)
            relay_ip = socket.inet_ntop(socket.AF_INET, tail[:4])
            relay_port = struct.unpack("!H", tail[4:6])[0]
            family = socket.AF_INET
        elif head[3] == 4:
            tail = recv_exact(ctrl, 18)
            relay_ip = socket.inet_ntop(socket.AF_INET6, tail[:16])
            relay_port = struct.unpack("!H", tail[16:18])[0]
            family = socket.AF_INET6
        else:
            raise AssertionError(f"bad UDP relay ATYP {head[3]}")
        stage = "udp-socket"
        udp = socket.socket(family, socket.SOCK_DGRAM)
        udp.settimeout(10)
        stage = "udp-connect"
        udp.connect((relay_ip, relay_port))
        qid = random.randrange(1, 65535)
        q = _dns_query(name, qid)
        h = name.encode("ascii")
        request = b"\x00\x00\x00\x03" + bytes([len(h)]) + h + struct.pack("!H", 53) + q
        stage = "udp-send"
        udp.send(request)
        stage = "udp-recv"
        reply, _ = udp.recvfrom(65535)
        if reply[:3] != b"\x00\x00\x00":
            raise AssertionError("bad UDP reply header")
        _, dns = _split_udp(reply)
        if len(dns) < 12 or struct.unpack("!H", dns[:2])[0] != qid:
            raise AssertionError("bad DNS-over-SOCKS5-UDP reply")
    except Exception as err:
        relay_desc = (
            f"{relay_ip}:{relay_port}" if "relay_ip" in locals() and "relay_port" in locals() else "?"
        )
        client_desc = "?"
        try:
            if udp is not None:
                client_desc = str(udp.getsockname())
        except OSError:
            pass
        raise AssertionError(
            f"udp stage={stage} relay={relay_desc} client={client_desc}: {err!r}"
        ) from err
    finally:
        if udp is not None:
            udp.close()
        ctrl.close()


def _split_udp(reply):
    ip, port, off = _read_addr(reply, 3)
    return (ip, port), reply[off:]


def malformed_once(proxy):
    host, port = proxy
    payloads = [
        b"",
        b"\x04\x01\x00\x50\x7f\x00\x00\x01\x00",
        b"\x05\x00",
        b"\x05\x01\x00",
        b"\x05\x01\x00\x05\x01\x00\x03\xff",
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"CONNECT\r\n\r\n",
        b"\x16\x03\x01\x00\x05hello",
        os.urandom(64),
    ]
    for payload in payloads:
        try:
            s = socket.create_connection((host, port), timeout=3)
            s.settimeout(0.5)
            if payload:
                s.sendall(payload)
            try:
                s.recv(1024)
            except OSError:
                pass
            s.close()
        except OSError:
            pass


def proc_snapshot(pid):
    if not pid:
        return None
    base = f"/proc/{pid}"
    try:
        with open(base + "/status", encoding="utf-8") as f:
            status = f.read()
        rss = hwm = threads = None
        for line in status.splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                hwm = int(line.split()[1])
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
        fds = len(os.listdir(base + "/fd"))
        return {"rss_kib": rss, "hwm_kib": hwm, "threads": threads, "fds": fds}
    except OSError as err:
        return {"error": str(err)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="127.0.0.1:1080")
    ap.add_argument("--http", type=int, default=400)
    ap.add_argument("--socks", type=int, default=400)
    ap.add_argument("--udp", type=int, default=50)
    ap.add_argument("--malformed", type=int, default=100)
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--pid", type=int)
    ap.add_argument("--pid-file")
    args = ap.parse_args()
    proxy = tuple([args.proxy.rsplit(":", 1)[0].strip("[]"), int(args.proxy.rsplit(":", 1)[1])])
    pid = args.pid
    if pid is None and args.pid_file:
        try:
            pid = int(open(args.pid_file).read().strip())
        except Exception:
            pid = None
    before = proc_snapshot(pid)
    print("before:", before)

    jobs = []
    for i in range(args.http):
        jobs.append(("http", http_plain_once))
    for i in range(args.socks):
        jobs.append(("socks", socks_connect_once))
    for i in range(args.udp):
        jobs.append(("udp", udp_associate_once))
    for i in range(args.malformed):
        jobs.append(("malformed", malformed_once))
    random.shuffle(jobs)
    lock = threading.Lock()
    counts = {}
    failures = []
    started = time.monotonic()

    def run_job(kind, fn):
        try:
            fn(proxy)
            with lock:
                counts[kind] = counts.get(kind, 0) + 1
        except Exception as err:  # noqa: BLE001
            with lock:
                failures.append((kind, repr(err)))
        if pid and (counts.get(kind, 0) % 100 == 0):
            snap = proc_snapshot(pid)
            if snap:
                print("progress:", kind, counts, snap, flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for f in [pool.submit(run_job, kind, fn) for kind, fn in jobs]:
            f.result()
    print(
        "counts:",
        counts,
        "failures:",
        len(failures),
        "failure_kinds:",
        dict(Counter(kind for kind, _ in failures)),
        "elapsed:",
        round(time.monotonic() - started, 2),
        flush=True,
    )
    if failures:
        for item in failures[:10]:
            print("FAIL", item)
    time.sleep(2)
    after = proc_snapshot(pid)
    print("after:", after)
    if before and after and "rss_kib" in before and "rss_kib" in after:
        print("rss_delta_kib:", after["rss_kib"] - before["rss_kib"], "fd_delta:", after["fds"] - before["fds"])
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
