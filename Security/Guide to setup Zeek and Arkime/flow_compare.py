#!/usr/bin/env python3
"""
flow_compare.py - pcap ke har flow (TCP/UDP/ICMP, tunnel ke andar ke flows samet) ka packet-count
Arkime ke saath milati hai aur sirf wahi flows dikhati hai jinme FARK hai.

Flow = (protocol, dono endpoints) ; direction ki parwah nahi. Ek flow ke Arkime sessions jod diye jaate hain.

USAGE (Arkime/OpenSearch chalte hone chahiye)
  python flow_compare.py "C:\\Users\\P\\Desktop\\pcappapa\\merged_output\\26_cdac_hp_1.pcap" --tags date26 hp1
  python flow_compare.py "<pcap>" --tags date26 hp1 --proto udp     # sirf UDP
"""
import argparse, json, socket, struct, sys, urllib.request

MAGICS = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
PNAME = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6", 132: "sctp"}


def v4(b):
    if len(b) < 20 or b[0] >> 4 != 4:
        return None
    ihl, pr = (b[0] & 15) * 4, b[9]
    s, d = socket.inet_ntoa(b[12:16]), socket.inet_ntoa(b[16:20])
    if pr in (6, 17, 132):
        if len(b) < ihl + 4:
            return None
        sp, dp = struct.unpack(">HH", b[ihl:ihl + 4])
        return PNAME[pr], (s, sp), (d, dp)
    if pr == 1:
        return "icmp", (s, None), (d, None)
    return None


def v6(b):
    if len(b) < 40:
        return None
    nh = b[6]
    s, d = socket.inet_ntop(socket.AF_INET6, b[8:24]), socket.inet_ntop(socket.AF_INET6, b[24:40])
    if nh in (6, 17, 132) and len(b) >= 44:
        sp, dp = struct.unpack(">HH", b[40:44])
        return PNAME[nh], (s, sp), (d, dp)
    if nh == 58:
        return "icmp6", (s, None), (d, None)
    return None


def inner_of(d, off):
    ihl, pr = (d[off] & 15) * 4, d[off + 9]
    tl = struct.unpack(">H", d[off + 2:off + 4])[0]
    p = d[off + ihl:off + tl]
    if pr == 4:
        return v4(p)
    if pr == 41:
        return v6(p)
    if len(p) < 4:
        return None
    fl, gp = struct.unpack(">HH", p[:4])
    o = 4 + (4 if fl & 0xC000 else 0) + (4 if fl & 0x2000 else 0) + (4 if fl & 0x1000 else 0)
    p = p[o:]
    if gp == 0x0800:
        return v4(p)
    if gp == 0x86DD:
        return v6(p)
    if gp == 0x6558 and len(p) >= 14:
        et, o2 = struct.unpack(">H", p[12:14])[0], 14
        while et in (0x8100, 0x88A8) and len(p) >= o2 + 4:
            et, o2 = struct.unpack(">H", p[o2 + 2:o2 + 4])[0], o2 + 4
        return v4(p[o2:]) if et == 0x0800 else v6(p[o2:]) if et == 0x86DD else None
    return None


def key(proto, a, b):
    ends = sorted([a, b], key=lambda x: (x[0], -1 if x[1] is None else x[1]))
    return (proto, ends[0], ends[1])


def pcap_flows(path):
    flows, skipped = {}, 0
    with open(path, "rb") as f:
        h = f.read(24)
        if len(h) < 24 or h[:4] not in MAGICS:
            sys.exit("pcap file nahi lagti")
        hdr = struct.Struct(MAGICS[h[:4]] + "IIII")
        while True:
            b = f.read(16)
            if len(b) < 16:
                break
            sec, frac, incl, orig = hdr.unpack(b)
            d = f.read(incl)
            if len(d) < incl:
                break
            if len(d) < 34:
                continue
            et, off = struct.unpack(">H", d[12:14])[0], 14
            while et in (0x8100, 0x88A8) and len(d) >= off + 4:
                et, off = struct.unpack(">H", d[off + 2:off + 4])[0], off + 4
            if et == 0x0800 and len(d) >= off + 20:
                t = inner_of(d, off) if d[off + 9] in (47, 4, 41) else v4(d[off:])
            elif et == 0x86DD:
                t = v6(d[off:])
            else:
                continue
            if t is None:
                skipped += 1
                continue
            k = key(*t)
            flows[k] = flows.get(k, 0) + 1
    return flows, skipped


def post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.load(r)


def arkime_flows(base, tags):
    base = base.rstrip("/")
    body = {"size": 10000, "_source": ["source.ip", "source.port", "destination.ip", "destination.port",
                                       "ipProtocol", "network.packets"],
            "query": {"bool": {"filter": [{"term": {"tags": t}} for t in tags]}}}
    r = post(base + "/arkime_sessions3-*/_search?scroll=5m", body)
    flows, n = {}, 0
    while True:
        hits = r["hits"]["hits"]
        if not hits:
            break
        for hit in hits:
            s = hit["_source"]
            pn = PNAME.get(int(s.get("ipProtocol", 0)), f"proto{s.get('ipProtocol')}")
            sp, dp = s["source"].get("port"), s["destination"].get("port")
            if pn in ("icmp", "icmp6"):
                sp = dp = None
            k = key(pn, (s["source"]["ip"], sp), (s["destination"]["ip"], dp))
            flows[k] = flows.get(k, 0) + int(s.get("network", {}).get("packets", 0))
            n += 1
        r = post(base + "/_search/scroll", {"scroll": "5m", "scroll_id": r["_scroll_id"]})
    return flows, n


def fmt(k):
    (p, a, b) = k
    f = lambda e: f"{e[0]}:{e[1]}" if e[1] is not None else e[0]
    return f"{p:5} {f(a)} <-> {f(b)}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--tags", nargs="+", required=True)
    ap.add_argument("--os", default="http://localhost:9200")
    ap.add_argument("--proto", choices=["tcp", "udp", "icmp", "icmp6"], help="sirf ye protocol")
    a = ap.parse_args()

    P, skipped = pcap_flows(a.pcap)
    A, nsess = arkime_flows(a.os, a.tags)
    protos = [a.proto] if a.proto else sorted({k[0] for k in P} | {k[0] for k in A})
    print(f"\nPcap flows: {len(P):,} (packets {sum(P.values()):,}; samajh na aaye wale {skipped})   "
          f"Arkime: {nsess:,} sessions -> {len(A):,} flows (packets {sum(A.values()):,})\n")
    bad_total = 0
    for pr in protos:
        pk = {k: v for k, v in P.items() if k[0] == pr}
        ak = {k: v for k, v in A.items() if k[0] == pr}
        diff = [(k, pk.get(k, 0), ak.get(k, 0)) for k in set(pk) | set(ak) if pk.get(k, 0) != ak.get(k, 0)]
        print(f"[{pr}] pcap packets {sum(pk.values()):,} / Arkime packets {sum(ak.values()):,}   "
              f"flows pcap {len(pk):,} / Arkime {len(ak):,}   FARK wale flows: {len(diff)}")
        for k, x, y in sorted(diff, key=lambda t: -abs(t[1] - t[2]))[:40]:
            print(f"     pcap {x:>6}  arkime {y:>6}   {fmt(k)}")
        bad_total += len(diff)
    print(f"\nKul FARK wale flows: {bad_total}")


if __name__ == "__main__":
    main()
