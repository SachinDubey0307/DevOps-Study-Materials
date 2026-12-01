#!/usr/bin/env python3
"""
find_odd.py - pcap me "ajeeb" IPv4 packets ke frame number dhoondhta hai:
   * jo TCP / UDP / ICMP nahi hain (GRE, IP-in-IP, 6in4 wagairah tunnels)
   * jinka IP header kharab lagta hai (version, header/total length, truncated, checksum)
Frame number wahi hai jo Wireshark ke 'No.' column me dikhta hai  ->  filter:  frame.number == N

USAGE
  python find_odd.py "C:\\Users\\P\\Desktop\\pcappapa\\merged_output\\26_cdac_hp_1.pcap"
"""
import socket, struct, sys, datetime

MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", False), b"\xa1\xb2\xc3\xd4": (">", False),
          b"\x4d\x3c\xb2\xa1": ("<", True), b"\xa1\xb2\x3c\x4d": (">", True)}
PN = {4: "ipip", 41: "ip6in4", 47: "gre"}


def csum_ok(hdr):
    s = 0
    for i in range(0, len(hdr) - 1, 2):
        s += (hdr[i] << 8) | hdr[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    odd_proto, bad = [], []
    with open(sys.argv[1], "rb") as f:
        h = f.read(24)
        if len(h) < 24 or h[:4] not in MAGICS:
            sys.exit("pcap file nahi lagti")
        end, nano = MAGICS[h[:4]]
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
            n += 1
            if len(d) < 14:
                continue
            et, off = struct.unpack(">H", d[12:14])[0], 14
            while et in (0x8100, 0x88A8) and len(d) >= off + 4:
                et, off = struct.unpack(">H", d[off + 2:off + 4])[0], off + 4
            if et != 0x0800:
                continue
            ts = datetime.datetime.fromtimestamp(sec).strftime("%Y-%m-%d %H:%M:%S")
            if len(d) < off + 20:
                bad.append((n, ts, "IP header se chhota (truncated)", "-", "-", 0))
                continue
            ihl = (d[off] & 0x0F) * 4
            tl = struct.unpack(">H", d[off + 2:off + 4])[0]
            proto = d[off + 9]
            src, dst = socket.inet_ntoa(d[off + 12:off + 16]), socket.inet_ntoa(d[off + 16:off + 20])
            fr = struct.unpack(">H", d[off + 6:off + 8])[0]
            why = []
            if d[off] >> 4 != 4:
                why.append("version 4 nahi")
            if ihl < 20:
                why.append(f"header length {ihl} < 20")
            elif len(d) >= off + ihl and not csum_ok(d[off:off + ihl]):
                why.append("IP header checksum galat")
            if tl < ihl:
                why.append(f"total length {tl} < header {ihl}")
            if tl > len(d) - off:
                why.append(f"total length {tl} > captured {len(d) - off}")
            if fr & 0x2000 or fr & 0x1FFF:
                why.append("fragment")
            if proto not in (1, 6, 17):
                odd_proto.append((n, ts, PN.get(proto, f"proto{proto}"), src, dst, tl))
            if why:
                bad.append((n, ts, "; ".join(why), src, dst, tl))

    print(f"\nFile: {sys.argv[1]}   frames: {n:,}")
    print(f"\n--- TCP/UDP/ICMP ke alawa IPv4 packets: {len(odd_proto)} ---")
    for r in odd_proto:
        print(f"  frame {r[0]:>7}  {r[1]}  {r[2]:7} {r[3]} -> {r[4]}  len {r[5]}")
    print(f"\n--- Kharab / sandehjanak IPv4 header wale packets: {len(bad)} ---")
    for r in bad[:50]:
        print(f"  frame {r[0]:>7}  {r[1]}  {r[3]} -> {r[4]}  len {r[5]}   [{r[2]}]")
    if len(bad) > 50:
        print(f"  ... aur {len(bad) - 50} aur")
    print("\nWireshark me:  frame.number == <N>   (ya  frame.number in {N1 N2 N3})")


if __name__ == "__main__":
    main()
