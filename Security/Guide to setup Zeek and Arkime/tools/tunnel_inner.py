#!/usr/bin/env python3
"""
tunnel_inner.py - GRE / IP-in-IP / 6in4 packets ke andar jhaankti hai.
Har tunnel packet ka: GRE version/flags, andar ka protocol, andar ke IP:port, aur lengths ka mel dikhati hai,
taaki jo packet baaki se alag ho (jise Arkime ne 'corrupt' maana ho) wo pakda ja sake.

USAGE
  python tunnel_inner.py "C:\\Users\\P\\Desktop\\pcappapa\\merged_output\\26_cdac_hp_1.pcap"
"""
import datetime, socket, struct, sys

MAGICS = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
PN = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6", 47: "gre", 4: "ipip", 41: "ip6in4"}
GRE_PROTO = {0x0800: "IPv4", 0x86DD: "IPv6", 0x6558: "Ethernet(TEB)", 0x880B: "PPP(PPTP)", 0x8847: "MPLS", 0x0806: "ARP"}


def inner_ipv4(b):
    if len(b) < 20:
        return "inner IPv4 header chhota", None, []
    ihl = (b[0] & 15) * 4
    tl = struct.unpack(">H", b[2:4])[0]
    pr = b[9]
    s, d = socket.inet_ntoa(b[12:16]), socket.inet_ntoa(b[16:20])
    notes = []
    if b[0] >> 4 != 4:
        notes.append("inner version 4 nahi")
    if tl != len(b):
        notes.append(f"inner total len {tl} != bacha hua {len(b)}")
    if pr in (6, 17) and len(b) >= ihl + 4:
        sp, dp = struct.unpack(">HH", b[ihl:ihl + 4])
        return f"{PN[pr]} {s}:{sp} -> {d}:{dp}", PN[pr], notes
    return f"{PN.get(pr, 'proto%d' % pr)} {s} -> {d}", PN.get(pr, f"proto{pr}"), notes


def inner_ipv6(b):
    if len(b) < 40:
        return "inner IPv6 header chhota", None, []
    nh = b[6]
    return f"{PN.get(nh, 'nh%d' % nh)} ({socket.inet_ntop(socket.AF_INET6, b[8:24])} -> {socket.inet_ntop(socket.AF_INET6, b[24:40])})", PN.get(nh, f"nh{nh}"), []


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    tally, rows = {}, []
    with open(sys.argv[1], "rb") as f:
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
            if len(d) < 34 or struct.unpack(">H", d[12:14])[0] != 0x0800:
                continue
            ihl = (d[14] & 15) * 4
            pr = d[14 + 9]
            if pr not in (47, 4, 41):
                continue
            tl = struct.unpack(">H", d[16:18])[0]
            payload = d[14 + ihl:14 + tl]
            src = socket.inet_ntoa(d[26:30])
            ts = datetime.datetime.fromtimestamp(sec).strftime("%H:%M:%S")
            notes, what, kind = [], "", None
            if pr == 47:
                if len(payload) < 4:
                    what, notes = "GRE header chhota", ["truncated GRE"]
                else:
                    fl, gp = struct.unpack(">HH", payload[:4])
                    ver, off = fl & 7, 4
                    fl_s = "".join(c for m, c in ((0x8000, "C"), (0x2000, "K"), (0x1000, "S")) if fl & m) or "-"
                    if fl & 0xC000:
                        off += 4
                    if fl & 0x2000:
                        off += 4
                    if fl & 0x1000:
                        off += 4
                    if ver != 0:
                        notes.append(f"GRE version {ver}")
                    if fl & 0x4000:
                        notes.append("routing flag")
                    inner = payload[off:]
                    pname = GRE_PROTO.get(gp, f"0x{gp:04x}")
                    if gp == 0x0800:
                        what, kind, nn = inner_ipv4(inner)
                    elif gp == 0x86DD:
                        what, kind, nn = inner_ipv6(inner)
                    elif gp == 0x6558:                      # Ethernet-in-GRE (TEB): andar poora Ethernet frame
                        if len(inner) < 14:
                            what, kind, nn = f"TEB inner {len(inner)}B (Ethernet header se chhota)", None, ["inner Ethernet header chhota"]
                        else:
                            et2, o2 = struct.unpack(">H", inner[12:14])[0], 14
                            while et2 in (0x8100, 0x88A8) and len(inner) >= o2 + 4:
                                et2, o2 = struct.unpack(">H", inner[o2 + 2:o2 + 4])[0], o2 + 4
                            if et2 == 0x0800:
                                w, kind, nn = inner_ipv4(inner[o2:])
                                what = f"eth {len(inner)}B ipv4 | {w}"
                            elif et2 == 0x86DD:
                                w, kind, nn = inner_ipv6(inner[o2:])
                                what = f"eth {len(inner)}B ipv6 | {w}"
                            else:
                                what, kind, nn = f"eth {len(inner)}B ethertype 0x{et2:04x}", None, [f"inner ethertype 0x{et2:04x} (IP nahi)"]
                    else:
                        what, kind, nn = f"andar: {pname}, {len(inner)}B", None, ["IP nahi"]
                    notes += nn
                    what = f"GRE v{ver} [{fl_s}] {pname} | {what}"
            elif pr == 4:
                what, kind, nn = inner_ipv4(payload)
                what, notes = "IPIP | " + what, nn
            else:
                what, kind, nn = inner_ipv6(payload)
                what, notes = "6in4 | " + what, nn
            tally[kind or "andar ka protocol samajh nahi aaya"] = tally.get(kind or "andar ka protocol samajh nahi aaya", 0) + 1
            rows.append((n, ts, src, tl, what, notes))

    print(f"\nFile: {sys.argv[1]}   tunnel packets: {len(rows)}\n")
    for r in rows:
        mark = "  <-- DHYAN" if r[5] else ""
        print(f"frame {r[0]:>6} {r[1]} {r[2]:16} outer len {r[3]:>4}  {r[4]}{mark}")
        if r[5]:
            print(f"{'':16}-> {'; '.join(r[5])}")
    print("\nAndar ke protocol ki ginti:")
    for k, v in sorted(tally.items(), key=lambda x: -x[1]):
        print(f"   {k:40}{v:>4}")
    print("\n(Zeek ne andar ke 30 UDP + 3 ICMP gine the; Arkime ne 29 UDP + 2 ICMP + 1 ICMPv6.)")


if __name__ == "__main__":
    main()
