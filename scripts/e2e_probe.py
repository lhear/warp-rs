#!/usr/bin/env python3
"""Black-box probe for a running warp-rs mixed proxy.

Run this on the same host or a trusted network. The proxy has no
authentication; never expose it to an untrusted network. Requires only the
Python standard library.

It verifies:
  * SOCKS5 no-auth negotiation (offering only user/pass returns 0x05 0xff)
  * HTTP CONNECT (domain target)
  * plain HTTP proxy forwarding (absolute URI)
  * SOCKS5 CONNECT (domain target, fast-connect path)
  * SOCKS5 UDP ASSOCIATE: domain-form IPv4 DNS, IPv6 literal DNS, FRAG drop
  * UDP association teardown on TCP control close
  * fast-connect response latency against a blackhole target (optional)

Example:
  python3 scripts/e2e_probe.py --proxy 127.0.0.1:1080
"""
import argparse
import random
import socket
import struct
import time


def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError("unexpected EOF")
        out.extend(chunk)
    return bytes(out)


def read_http_response(sock, limit=300_000):
    data = bytearray()
    while len(data) < limit:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data.extend(chunk)
        marker = data.find(b"\r\n\r\n")
        if marker >= 0:
            content_length = None
            for line in data[:marker].lower().split(b"\r\n"):
                if line.startswith(b"content-length:"):
                    try:
                        content_length = int(line.split(b":", 1)[1].strip())
                    except ValueError:
                        content_length = None
            if content_length is not None and len(data) >= marker + 4 + content_length:
                break
            if b"example domain" in data.lower():
                break
    return bytes(data)


def parse_addr(buf, offset):
    atyp = buf[offset]
    offset += 1
    if atyp == 1:
        ip = socket.inet_ntop(socket.AF_INET, buf[offset:offset + 4])
        offset += 4
    elif atyp == 4:
        ip = socket.inet_ntop(socket.AF_INET6, buf[offset:offset + 16])
        offset += 16
    elif atyp == 3:
        length = buf[offset]
        offset += 1
        ip = buf[offset:offset + length].decode("ascii")
        offset += length
    else:
        raise ValueError(f"bad ATYP {atyp}")
    port = struct.unpack("!H", buf[offset:offset + 2])[0]
    return ip, port, offset + 2


def socks_greeting(sock, methods=b"\x00"):
    sock.sendall(bytes([5, len(methods)]) + methods)
    return recv_exact(sock, 2)


def read_socks_reply(sock):
    head = recv_exact(sock, 4)
    if head[0] != 5:
        raise AssertionError(f"bad SOCKS reply version: {head!r}")
    if head[3] == 1:
        tail = recv_exact(sock, 6)
        bind = (socket.inet_ntop(socket.AF_INET, tail[:4]), struct.unpack("!H", tail[4:])[0])
    elif head[3] == 4:
        tail = recv_exact(sock, 18)
        bind = (socket.inet_ntop(socket.AF_INET6, tail[:16]), struct.unpack("!H", tail[16:])[0])
    elif head[3] == 3:
        length = recv_exact(sock, 1)[0]
        tail = recv_exact(sock, length + 2)
        bind = (tail[:length].decode("ascii"), struct.unpack("!H", tail[length:])[0])
    else:
        raise AssertionError(f"bad SOCKS BND ATYP {head[3]}")
    return head[1], bind


def dns_query(name, qid, qtype=1):
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    return q + b"\x00" + struct.pack("!HH", qtype, 1)


def check_http_connect(proxy):
    host, port = proxy
    s = socket.create_connection((host, port), timeout=8)
    s.settimeout(15)
    try:
        s.sendall(
            b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n"
        )
        head = recv_exact(s, 12)
        if head != b"HTTP/1.1 200":
            raise AssertionError(f"CONNECT failed: {head!r}")
        rest = bytearray()
        while b"\r\n\r\n" not in rest:
            rest.extend(s.recv(4096))
        s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        data = read_http_response(s)
        if b" 200 " not in data.split(b"\r\n", 1)[0] or b"Example Domain" not in data:
            raise AssertionError(f"CONNECT target response bad ({len(data)} bytes)")
    finally:
        s.close()


def check_plain_http(proxy):
    host, port = proxy
    s = socket.create_connection((host, port), timeout=8)
    s.settimeout(15)
    try:
        s.sendall(
            b"GET http://example.com/ HTTP/1.1\r\n"
            b"Host: example.com\r\nConnection: close\r\n\r\n"
        )
        data = read_http_response(s)
        if b" 200 " not in data.split(b"\r\n", 1)[0] or b"Example Domain" not in data:
            raise AssertionError(f"plain HTTP response bad ({len(data)} bytes): {data[:200]!r}")
    finally:
        s.close()


def check_socks_connect(proxy):
    host, port = proxy
    s = socket.create_connection((host, port), timeout=8)
    s.settimeout(15)
    try:
        assert socks_greeting(s) == b"\x05\x00", "SOCKS no-auth negotiation failed"
        target = b"example.com"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(target)]) + target + struct.pack("!H", 80))
        rep, bind = read_socks_reply(s)
        if rep != 0:
            raise AssertionError(f"SOCKS CONNECT rep={rep}")
        s.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
        data = read_http_response(s)
        if b" 200 " not in data.split(b"\r\n", 1)[0] or b"Example Domain" not in data:
            raise AssertionError(f"SOCKS target response bad ({len(data)} bytes)")
    finally:
        s.close()


def check_udp(proxy):
    host, port = proxy
    ctrl = socket.create_connection((host, port), timeout=8)
    ctrl.settimeout(10)
    udp = None
    try:
        assert socks_greeting(ctrl) == b"\x05\x00", "SOCKS no-auth negotiation failed"
        ctrl.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)
        rep, bind = read_socks_reply(ctrl)
        if rep != 0:
            raise AssertionError(f"UDP ASSOCIATE rep={rep}")
        relay_ip, relay_port = bind
        family = socket.AF_INET6 if ":" in relay_ip else socket.AF_INET
        udp = socket.socket(family, socket.SOCK_DGRAM)
        udp.settimeout(10)
        udp.connect((relay_ip, relay_port))
        qid = random.randrange(1, 65535)
        name = "one.one.one.one"
        header = b"\x00\x00\x00\x03" + bytes([len(name)]) + name.encode() + struct.pack("!H", 53)
        udp.send(header + dns_query(name, qid, 1))
        data, _ = udp.recvfrom(65535)
        src_ip, src_port, off = parse_addr(data, 3)
        dns = data[off:]
        if data[:3] != b"\x00\x00\x00" or src_port != 53 or len(dns) < 12:
            raise AssertionError(f"bad SOCKS UDP header/source: {src_ip}:{src_port}")
        if struct.unpack("!H", dns[:2])[0] != qid or (dns[3] & 15) != 0 or struct.unpack("!H", dns[6:8])[0] == 0:
            raise AssertionError(f"bad DNS reply via SOCKS UDP from {src_ip}")
        # IPv6 literal through the same association.
        ip6 = "2606:4700:4700::1111"
        qid6 = (qid + 17) & 0xFFFF or 1
        header6 = b"\x00\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, ip6) + struct.pack("!H", 53)
        udp.send(header6 + dns_query("one.one.one.one", qid6, 28))
        data6, _ = udp.recvfrom(65535)
        src_ip6, src_port6, off6 = parse_addr(data6, 3)
        dns6 = data6[off6:]
        if src_ip6 != ip6 or src_port6 != 53 or struct.unpack("!H", dns6[:2])[0] != qid6:
            raise AssertionError(f"bad IPv6 SOCKS UDP reply from {src_ip6}:{src_port6}")
        # RFC 1928: FRAG != 0 must be dropped when fragmentation is unsupported.
        frag = b"\x00\x00\x01\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53) + dns_query(name, 0xABCD, 1)
        udp.send(frag)
        udp.settimeout(0.8)
        try:
            while True:
                packet, _ = udp.recvfrom(65535)
                if packet[2] == 0 and len(packet) > 10 and packet[10:12] == b"\xab\xcd":
                    raise AssertionError("FRAG!=0 datagram was forwarded")
        except socket.timeout:
            pass
        ctrl.close()
        time.sleep(0.2)
        udp.settimeout(0.8)
        try:
            udp.send(header + dns_query(name, 0x1234, 1))
            reply, _ = udp.recvfrom(65535)
            raise AssertionError(f"UDP relay still answered after control close ({len(reply)} bytes)")
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
    finally:
        if udp is not None:
            udp.close()
        try:
            ctrl.close()
        except OSError:
            pass


def check_fast_connect(proxy, blackhole):
    host, port = proxy
    target_host, target_port = blackhole
    # HTTP CONNECT
    s = socket.create_connection((host, port), timeout=5)
    s.settimeout(3)
    try:
        t = time.monotonic()
        s.sendall(
            f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n".encode()
        )
        data = s.recv(4096)
        elapsed_http = time.monotonic() - t
        if b" 200 " not in data.split(b"\r\n", 1)[0]:
            raise AssertionError(f"fast HTTP CONNECT reply was not 200: {data[:100]!r}")
    finally:
        s.close()
    # SOCKS5 CONNECT
    s = socket.create_connection((host, port), timeout=5)
    s.settimeout(3)
    try:
        t = time.monotonic()
        assert socks_greeting(s) == b"\x05\x00"
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton(target_host) + struct.pack("!H", target_port)
        )
        rep, _ = read_socks_reply(s)
        elapsed_socks = time.monotonic() - t
        if rep != 0:
            raise AssertionError(f"fast SOCKS5 CONNECT rep={rep}")
    finally:
        s.close()
    if elapsed_http > 0.5 or elapsed_socks > 0.5:
        raise AssertionError(
            f"fast connect waited for upstream? http={elapsed_http:.3f}s socks={elapsed_socks:.3f}s"
        )
    return elapsed_http, elapsed_socks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="127.0.0.1:1080")
    ap.add_argument("--skip-fast-connect", action="store_true")
    ap.add_argument("--blackhole", default="10.255.255.1:81")
    args = ap.parse_args()
    host, port = args.proxy.rsplit(":", 1)
    proxy = (host.strip("[]"), int(port))

    # Unsupported auth methods only -> 0xff, no username/password implementation.
    s = socket.create_connection(proxy, timeout=5)
    s.settimeout(5)
    assert socks_greeting(s, b"\x02") == b"\x05\xff", "server selected unsupported auth"
    s.close()
    print("PASS SOCKS5 no-auth only (only 0x02 offered -> 0x05ff)")

    for name, fn in [
        ("HTTP CONNECT example.com:80", check_http_connect),
        ("plain HTTP GET http://example.com/", check_plain_http),
        ("SOCKS5 CONNECT example.com:80", check_socks_connect),
        ("SOCKS5 UDP ASSOCIATE (IPv4 domain + IPv6 literal + FRAG + close)", check_udp),
    ]:
        fn(proxy)
        print("PASS", name)

    if not args.skip_fast_connect:
        bh_host, bh_port = args.blackhole.rsplit(":", 1)
        bh = (bh_host, int(bh_port))
        http_t, socks_t = check_fast_connect(proxy, bh)
        print(f"PASS fast-connect replies: HTTP={http_t * 1000:.2f} ms, SOCKS5={socks_t * 1000:.2f} ms")
    print("ALL E2E CHECKS PASSED")


if __name__ == "__main__":
    main()
