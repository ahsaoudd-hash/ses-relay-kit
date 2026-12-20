"""Minimal DNS TXT lookup over UDP/TCP (standard library only), used for SPF checks."""
import random
import socket
import struct


def _name(qname):
    out = b""
    for label in qname.rstrip(".").split("."):
        b = label.encode("idna")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _skip_name(buf, i):
    while True:
        n = buf[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += n + 1


def _query(server, packet, tcp):
    if tcp:
        with socket.create_connection((server, 53), timeout=5) as s:
            s.sendall(struct.pack(">H", len(packet)) + packet)
            data = b""
            while len(data) < 2 or len(data) < 2 + struct.unpack(">H", data[:2])[0]:
                chunk = s.recv(65535)
                if not chunk:
                    break
                data += chunk
            return data[2:]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(packet, (server, 53))
        return s.recv(65535)


def txt(qname, server="1.1.1.1"):
    """-> list of TXT strings (each record's chunks joined); [] for no records / NXDOMAIN"""
    qid = random.randint(0, 0xFFFF)
    packet = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _name(qname) + struct.pack(">HH", 16, 1)
    buf = _query(server, packet, False)
    if struct.unpack(">H", buf[2:4])[0] & 0x0200:       # truncated
        buf = _query(server, packet, True)
    rid, flags, qd, an = struct.unpack(">HHHH", buf[:8])
    if rid != qid:
        raise OSError("DNS id mismatch")
    rcode = flags & 0xF
    if rcode == 3:
        return []
    if rcode:
        raise OSError("DNS error rcode %d for %s" % (rcode, qname))
    i = 12
    for _ in range(qd):
        i = _skip_name(buf, i) + 4
    out = []
    for _ in range(an):
        i = _skip_name(buf, i)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", buf[i:i + 10])
        i += 10
        if rtype == 16:
            j, parts = i, []
            while j < i + rdlen:
                n = buf[j]
                parts.append(buf[j + 1:j + 1 + n].decode("utf-8", "replace"))
                j += n + 1
            out.append("".join(parts))
        i += rdlen
    return out
