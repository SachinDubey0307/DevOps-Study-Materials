#!/usr/bin/env python3
"""
dup_check.py - pcap me wahi "duplicate" packets dhoondhta hai jo Arkime ki dedup setting hata deti hai.

Arkime (5.0+) me enablePacketDedup=true hota hai: agar 2 second (dedupSeconds) ke andar
IP header + TCP/UDP header (TTL ko chhodkar) bilkul same wala packet dobara aaye, to wo drop ho jata hai.
Ye script wahi hisaab khud lagakar batati hai ki kitne packets aise hain, kaun se IP ke, aur
kya unka payload bhi same hai (asli copy) ya sirf header same hai (scanner ka dobara bheja probe).

Sirf Python chahiye.

USAGE
  python dup_check.py "C:\\Users\\P\\Desktop\\pcappapa\\merged_output\\26_cdac_hp_1.pcap"
  python dup_check.py "<pcap>" --seconds 2
"""
import argparse, hashlib, socket, struct, sys

MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", False), b"\xa1\xb2\xc3\xd4": (">", False),
          b"\x4d\x3c\xb2\xa1": ("<", True), b"\xa1\xb2\x3c\x4d": (">", True)}
PN = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 4: "ipip", 41: "ip6in4"}
FL = [(0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U")]


def h8(b):
    return hashlib.blake2b(b, digest_size=8).digest()


def flags(f):
    return "".join(n for m, n in FL if f & m) or "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--seconds", type=float, default=2.0, help="dedup window (Arkime default 2)")
    a = ap.parse_args()
    win = int(a.seconds * 1e9)

    seen = {}                      # key -> (ts, full_hash, descr)
    tot = ip_pk = 0
    dups = {}                      # proto -> count
    same_payload = diff_payload = 0
    gaps = {"0 (same timestamp)": 0, "<= 1 ms": 0, "<= 100 ms": 0, "<= window": 0}
    src_count, samples = {}, []

    with open(a.pcap, "rb") as f:
        h = f.read(24)
        if len(h) < 24 or h[:4] not in MAGICS:
            sys.exit("pcap file nahi lagti")
        end, nano = MAGICS[h[:4]]
        link = struct.unpack(end + "I", h[20:24])[0]
        hdr = struct.Struct(end + "IIII")
        n = 0
        while True:
            b = f.read(16)
            if len(b) < 16:
                break
            sec, frac, incl, orig = hdr.unpack(b)
            d = f.read(incl)
            if len(d) < incl:
                break
            tot += 1
            ts = sec * 10**9 + (frac if nano else frac * 1000)
            if link != 1 or len(d) < 34:
                continue
            et, off = struct.unpack(">H", d[12:14])[0], 14
            while et in (0x8100, 0x88A8) and len(d) >= off + 4:
                et, off = struct.unpack(">H", d[off + 2:off + 4])[0], off + 4
            if et != 0x0800:
                continue
            ihl = (d[off] & 0x0F) * 4
            if ihl < 20 or len(d) < off + ihl:
                continue
            ip_pk += 1
            tl = struct.unpack(">H", d[off + 2:off + 4])[0]
            ippkt = bytearray(d[off:off + tl])
            ippkt[8] = 0                       # TTL ignore
            ippkt[10:12] = b"\0\0"             # IP checksum ignore (TTL badalne se badalta hai)
            proto, l4 = ippkt[9], ihl
            if proto == 6 and len(ippkt) >= l4 + 20:
                l4h = bytes(ippkt[l4:l4 + (ippkt[l4 + 12] >> 4) * 4])
            elif proto == 17 and len(ippkt) >= l4 + 8:
                l4h = bytes(ippkt[l4:l4 + 8])
            else:
                l4h = b""
            key = h8(bytes(ippkt[:ihl]) + l4h)
            full = h8(bytes(ippkt))
            pn = PN.get(proto, f"proto{proto}")
            src = socket.inet_ntoa(bytes(ippkt[12:16]))
            dst = socket.inet_ntoa(bytes(ippkt[16:20]))
            if proto in (6, 17) and len(l4h) >= 4:
                sp, dp = struct.unpack(">HH", l4h[:4])
                desc = f"{pn} {src}:{sp} -> {dst}:{dp}" + (f" [{flags(l4h[13])}]" if proto == 6 else "")
            else:
                desc = f"{pn} {src} -> {dst}"
            prev = seen.get(key)
            if prev and ts - prev[0] <= win:
                dups[pn] = dups.get(pn, 0) + 1
                src_count[src] = src_count.get(src, 0) + 1
                gap = ts - prev[0]
                gaps["0 (same timestamp)" if gap == 0 else "<= 1 ms" if gap <= 10**6
                     else "<= 100 ms" if gap <= 10**8 else "<= window"] += 1
                if prev[1] == full:
                    same_payload += 1
                else:
                    diff_payload += 1
                if len(samples) < 8:
                    samples.append((gap / 1e6, desc, prev[1] == full, len(ippkt)))
            else:
                seen[key] = (ts, full)
            n += 1
            if n % 200000 == 0:
                seen = {k: v for k, v in seen.items() if ts - v[0] <= win}

    total_dups = sum(dups.values())
    print(f"\nFile              : {a.pcap}")
    print(f"Total frames      : {tot:,}   IPv4 packets: {ip_pk:,}   dedup window: {a.seconds}s")
    print(f"\nDUPLICATE (Arkime ke hisaab se) packets: {total_dups:,}")
    for p, c in sorted(dups.items(), key=lambda x: -x[1]):
        print(f"   {p:8}{c:>10,}")
    print(f"\nPayload bhi bilkul same (asli copy)     : {same_payload:,}")
    print(f"Sirf header same, payload alag          : {diff_payload:,}")
    print("\nDono copies ke beech time ka fark:")
    for k, v in gaps.items():
        print(f"   {k:22}{v:>10,}")
    print("\nSabse zyada duplicate bhejne wale source IP:")
    for ip, c in sorted(src_count.items(), key=lambda x: -x[1])[:10]:
        print(f"   {ip:18}{c:>8,}")
    print("\nNamune (gap ms, packet, payload-same?, bytes):")
    for g, ds, ps, ln in samples:
        print(f"   {g:9.3f}  {ds}   {'same' if ps else 'DIFF'}  {ln}B")
    print("\nArkime ke log wali 'pstats' ki aakhri ginti (jaise 1964) se is 'DUPLICATE' total ko milao.")


if __name__ == "__main__":
    main()
