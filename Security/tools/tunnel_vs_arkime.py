#!/usr/bin/env python3
"""
tunnel_vs_arkime.py - pcap ke har tunnel packet (GRE / IP-in-IP / 6in4) ke ANDAR ke IP:port nikalti hai
aur Arkime (OpenSearch) me dhoondhti hai ki us packet ka session bana ya nahi. Jo nahi bana wo MISSING dikhta hai.

USAGE (Arkime/OpenSearch chalte hone chahiye)
  python tunnel_vs_arkime.py "C:\\Users\\P\\Desktop\\pcappapa\\merged_output\\26_cdac_hp_1.pcap" --tags date26 hp1
"""
import argparse, json, socket, struct, sys, urllib.request

MAGICS = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
IPPROTO = {"udp": 17, "icmp": 1, "icmp6": 58, "tcp": 6}


def v4(b):
    if len(b) < 20 or b[0] >> 4 != 4:
        return None
    ihl, pr = (b[0] & 15) * 4, b[9]
    s, d = socket.inet_ntoa(b[12:16]), socket.inet_ntoa(b[16:20])
    if pr in (6, 17) and len(b) >= ihl + 4:
        sp, dp = struct.unpack(">HH", b[ihl:ihl + 4])
        return ("tcp" if pr == 6 else "udp", s, sp, d, dp)
    return ("icmp" if pr == 1 else f"proto{pr}", s, None, d, None)


def v6(b):
    if len(b) < 40:
        return None
    nh = b[6]
    return ("icmp6" if nh == 58 else f"nh{nh}", socket.inet_ntop(socket.AF_INET6, b[8:24]), None,
            socket.inet_ntop(socket.AF_INET6, b[24:40]), None)


def inner_of(d):
    ihl, pr = (d[14] & 15) * 4, d[14 + 9]
    tl = struct.unpack(">H", d[16:18])[0]
    p = d[14 + ihl:14 + tl]
    if pr == 4:
        return v4(p)
    if pr == 41:
        return v6(p)
    if len(p) < 4:
        return None
    fl, gp = struct.unpack(">HH", p[:4])
    off = 4 + (4 if fl & 0xC000 else 0) + (4 if fl & 0x2000 else 0) + (4 if fl & 0x1000 else 0)
    p = p[off:]
    if gp == 0x0800:
        return v4(p)
    if gp == 0x86DD:
        return v6(p)
    if gp == 0x6558 and len(p) >= 14:
        et, o = struct.unpack(">H", p[12:14])[0], 14
        while et in (0x8100, 0x88A8) and len(p) >= o + 4:
            et, o = struct.unpack(">H", p[o + 2:o + 4])[0], o + 4
        return v4(p[o:]) if et == 0x0800 else v6(p[o:]) if et == 0x86DD else None
    return None


def count(base, tags, t):
    kind, s, sp, d, dp = t
    f = [{"term": {"tags": x}} for x in tags]
    f += [{"term": {"source.ip": s}}, {"term": {"destination.ip": d}}]
    if sp is not None:
        f += [{"term": {"source.port": sp}}, {"term": {"destination.port": dp}}]
    if kind in IPPROTO:
        f.append({"term": {"ipProtocol": IPPROTO[kind]}})
    req = urllib.request.Request(base.rstrip("/") + "/arkime_sessions3-*/_count",
                                 data=json.dumps({"query": {"bool": {"filter": f}}}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)["count"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--tags", nargs="+", required=True)
    ap.add_argument("--os", default="http://localhost:9200")
    a = ap.parse_args()
    rows = []
    with open(a.pcap, "rb") as f:
        h = f.read(24)
        if len(h) < 24 or h[:4] not in MAGICS:
            sys.exit("pcap file nahi lagti")
        hdr = struct.Struct(MAGICS[h[:4]] + "IIII")
        n = 0
        while True:
            b = f.read(16)
            if len(b) < 16:
                break
            sec, frac, incl, orig = hdr.unpack(b)
            d = f.read(incl)
            if len(d) < incl:
                break
            n += 1
            if len(d) >= 34 and struct.unpack(">H", d[12:14])[0] == 0x0800 and d[14 + 9] in (47, 4, 41):
                t = inner_of(d)
                outer = socket.inet_ntoa(d[26:30])
                rows.append((n, outer, d[14 + 9], t))
    missing = 0
    print(f"\nTunnel packets: {len(rows)}   Arkime tags: {a.tags}\n")
    for n, outer, op, t in rows:
        if not t:
            print(f"frame {n:>6}  outer {outer:16} andar ka IP samajh nahi aaya")
            missing += 1
            continue
        c = count(a.os, a.tags, t)
        ep = f"{t[1]}:{t[2]} -> {t[3]}:{t[4]}" if t[2] is not None else f"{t[1]} -> {t[3]}"
        status = f"Arkime me {c} session" if c else "MISSING  <-- Arkime me nahi mila"
        missing += 0 if c else 1
        print(f"frame {n:>6}  outer {outer:16} {t[0]:6} {ep:62} {status}")
    print(f"\nMISSING: {missing} / {len(rows)}")


if __name__ == "__main__":
    main()
