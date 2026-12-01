#!/usr/bin/env python3
"""
verify_arkime.py - ek pcap ka teen jagah se hisaab milata hai:
    1) pcap file  (asli packets, khud padhkar)
    2) Zeek conn.log
    3) Arkime / OpenSearch (jo import ho chuka)

Sirf Python chahiye (koi pip install nahi). OpenSearch http://localhost:9200 par chalu hona chahiye.

USAGE (ek honeypot + ek date)
  python verify_arkime.py --pcap "C:\\Users\\P\\Desktop\\pcappapa\\merged_output\\26_cdac_hp_1.pcap" ^
      --conn "C:\\Users\\P\\Desktop\\pcappapa\\merged_output\\zeek_logs\\26\\cdac_hp_1\\conn.log" ^
      --tags date26 hp1
"""
import argparse, json, struct, sys, urllib.request

MAGICS = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
          b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
PROTO_NAME = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6"}


def scan_pcap(path):
    c = {"frames": 0, "bytes": 0, "ip4": 0, "ip6": 0, "arp": 0, "other": 0,
         "zero_len": 0, "truncated": 0, "link": None, "proto": {}}
    with open(path, "rb") as f:
        h = f.read(24)
        if len(h) < 24 or h[:4] not in MAGICS:
            sys.exit(f"Ye pcap file nahi lagti: {path}")
        end = MAGICS[h[:4]]
        c["link"] = struct.unpack(end + "I", h[20:24])[0]
        hdr = struct.Struct(end + "IIII")
        while True:
            b = f.read(16)
            if len(b) < 16:
                break
            sec, frac, incl, orig = hdr.unpack(b)
            data = f.read(incl)
            if len(data) < incl:
                c["truncated"] += 1
                break
            c["frames"] += 1
            c["bytes"] += incl
            if incl == 0:
                c["zero_len"] += 1
            if c["link"] != 1 or incl < 14:
                c["other"] += 1
                continue
            et, off = struct.unpack(">H", data[12:14])[0], 14
            while et in (0x8100, 0x88A8) and len(data) >= off + 4:   # VLAN tag(s)
                et, off = struct.unpack(">H", data[off + 2:off + 4])[0], off + 4
            if et == 0x0800 and len(data) >= off + 20:
                c["ip4"] += 1
                p = PROTO_NAME.get(data[off + 9], f"proto{data[off + 9]}")
                c["proto"][p] = c["proto"].get(p, 0) + 1
            elif et == 0x86DD and len(data) >= off + 40:
                c["ip6"] += 1
                p = PROTO_NAME.get(data[off + 6], f"proto{data[off + 6]}")
                c["proto"][p] = c["proto"].get(p, 0) + 1
            elif et == 0x0806:
                c["arp"] += 1
            else:
                c["other"] += 1
    return c


def scan_zeek(path):
    z = {"rows": 0, "pkts": 0, "proto": {}}
    idx = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#fields"):
                names = line.rstrip("\n").split("\t")[1:]
                idx = (names.index("proto"), names.index("orig_pkts"), names.index("resp_pkts"))
                continue
            if line.startswith("#") or idx is None:
                continue
            p = line.rstrip("\n").split("\t")
            pr = p[idx[0]]
            n = sum(int(x) for x in (p[idx[1]], p[idx[2]]) if x not in ("-", ""))
            z["rows"] += 1
            z["pkts"] += n
            d = z["proto"].setdefault(pr, [0, 0])
            d[0] += 1
            d[1] += n
    return z


def os_post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.load(r)


def scan_arkime(base, tags):
    q = {"bool": {"filter": [{"term": {"tags": t}} for t in tags]}}
    body = {"size": 0, "track_total_hits": True, "query": q,
            "aggs": {"pk": {"sum": {"field": "network.packets"}},
                     "by": {"terms": {"field": "ipProtocol", "size": 30},
                            "aggs": {"pk": {"sum": {"field": "network.packets"}}}}}}
    r = os_post(base.rstrip("/") + "/arkime_sessions3-*/_search", body)
    a = {"sessions": r["hits"]["total"]["value"],
         "pkts": int(r["aggregations"]["pk"]["value"] or 0), "proto": {}}
    for b in r["aggregations"]["by"]["buckets"]:
        a["proto"][PROTO_NAME.get(int(b["key"]), f"proto{b['key']}")] = [b["doc_count"], int(b["pk"]["value"] or 0)]
    if a["sessions"] and a["pkts"] == 0:
        s = os_post(base.rstrip("/") + "/arkime_sessions3-*/_search", {"size": 1, "query": q})
        print("[!] 'network.packets' field nahi mila. Ek document ki keys:",
              list(s["hits"]["hits"][0]["_source"].keys()))
    return a


def verdict(ok):
    return "MATCH" if ok else "DIFFERENT  <-- dhyan do"


def main():
    ap = argparse.ArgumentParser(description="pcap vs Zeek vs Arkime hisaab")
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--conn", required=True, help="Zeek conn.log")
    ap.add_argument("--tags", nargs="+", required=True, help="Arkime tags, e.g. date26 hp1")
    ap.add_argument("--os", default="http://localhost:9200", help="OpenSearch URL")
    a = ap.parse_args()

    p, z, k = scan_pcap(a.pcap), scan_zeek(a.conn), scan_arkime(a.os, a.tags)
    ip = p["ip4"] + p["ip6"]

    print("\n=== 1) PCAP FILE (khud padha) ===")
    print(f"  Total frames      : {p['frames']:,}   (bytes {p['bytes']:,})")
    print(f"  IPv4 / IPv6       : {p['ip4']:,} / {p['ip6']:,}   -> IP total {ip:,}")
    print(f"  ARP / baaki non-IP: {p['arp']:,} / {p['other']:,}")
    print(f"  Zero-length frame : {p['zero_len']}   Truncated tail: {p['truncated']}")
    print("\n=== 2) ZEEK conn.log ===")
    print(f"  Connections       : {z['rows']:,}")
    print(f"  Packets (orig+resp): {z['pkts']:,}")
    print("\n=== 3) ARKIME (OpenSearch) ===")
    print(f"  Tags              : {a.tags}")
    print(f"  Sessions          : {k['sessions']:,}")
    print(f"  Packets           : {k['pkts']:,}")

    print("\n=== PROTOCOL-WISE ===")
    print(f"  {'proto':8}{'pcap pkts':>12}{'zeek conns':>12}{'zeek pkts':>12}{'arkime sess':>13}{'arkime pkts':>13}")
    for pr in sorted(set(p["proto"]) | set(z["proto"]) | set(k["proto"])):
        zc, zp = z["proto"].get(pr, [0, 0])
        kc, kp = k["proto"].get(pr, [0, 0])
        print(f"  {pr:8}{p['proto'].get(pr, 0):>12,}{zc:>12,}{zp:>12,}{kc:>13,}{kp:>13,}")

    print("\n=== VERDICT (packet level) ===")
    print(f"  pcap IP packets == Arkime packets : {verdict(ip == k['pkts'])}   ({ip:,} vs {k['pkts']:,}, fark {ip - k['pkts']:+,})")
    print(f"  pcap IP packets == Zeek packets   : {verdict(ip == z['pkts'])}   ({ip:,} vs {z['pkts']:,}, fark {ip - z['pkts']:+,})")
    print(f"  Zeek packets    == Arkime packets : {verdict(z['pkts'] == k['pkts'])}   ({z['pkts']:,} vs {k['pkts']:,}, fark {z['pkts'] - k['pkts']:+,})")
    print(f"  Sessions: Zeek {z['rows']:,} vs Arkime {k['sessions']:,}  (fark {k['sessions'] - z['rows']:+,}; "
          "dono tool session alag banate hain, asli test upar packets ka hai)")
    print("\nNote: non-IP frames (ARP wagairah) Zeek aur Arkime ke session me nahi aate, isliye 'Total frames' "
          "se nahi, 'IP total' se milao.")


if __name__ == "__main__":
    main()
