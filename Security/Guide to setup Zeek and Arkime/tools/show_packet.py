#!/usr/bin/env python3
"""
show_packet.py - pcap me ek UDP/TCP packet dhoondhkar uske IP/UDP header ki jaanch dikhata hai.

USAGE
  python show_packet.py "<pcap>" --src 117.231.228.21 --sport 59140 --dst 117.254.54.52 --dport 43608
  (kuch bhi chhod sakte ho; jo diya wahi match hoga, dono directions me)
"""
import argparse, datetime, socket, struct, sys

MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", False), b"\xa1\xb2\xc3\xd4": (">", False),
          b"\x4d\x3c\xb2\xa1": ("<", True), b"\xa1\xb2\x3c\x4d": (">", True)}


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum((b[i] << 8) | b[i + 1] for i in range(0, len(b), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--src")
    ap.add_argument("--sport", type=int)
    ap.add_argument("--dst")
    ap.add_argument("--dport", type=int)
    a = ap.parse_args()
    found = 0
    with open(a.pcap, "rb") as f:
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
            if len(d) < 34 or struct.unpack(">H", d[12:14])[0] != 0x0800 or d[14 + 9] not in (6, 17):
                continue
            off, ihl = 14, (d[14] & 15) * 4
            s, ds = socket.inet_ntoa(d[26:30]), socket.inet_ntoa(d[30:34])
            sp, dp = struct.unpack(">HH", d[off + ihl:off + ihl + 4])

            def ok(x, y, p, q):
                return (x is None or x == y) and (p is None or p == q)
            fwd = ok(a.src, s, a.sport, sp) and ok(a.dst, ds, a.dport, dp)
            rev = ok(a.src, ds, a.sport, dp) and ok(a.dst, s, a.dport, sp)
            if not (fwd or rev):
                continue
            found += 1
            pr = d[off + 9]
            tl = struct.unpack(">H", d[off + 2:off + 4])[0]
            fr = struct.unpack(">H", d[off + 6:off + 8])[0]
            ts = datetime.datetime.fromtimestamp(sec).strftime("%Y-%m-%d %H:%M:%S") + f".{frac:0{9 if nano else 6}d}"
            print(f"\n=== frame {n}   {ts}   {s}:{sp} -> {ds}:{dp}   {'UDP' if pr == 17 else 'TCP'} ===")
            print(f"  Captured frame     : {len(d)} bytes   (pcap 'orig' length {orig})")
            print(f"  IP header length   : {ihl}   IP total length: {tl}   TTL {d[off + 8]}   ID {struct.unpack('>H', d[off + 4:off + 6])[0]}")
            print(f"  IP header checksum : {'sahi' if csum(d[off:off + ihl]) == 0xFFFF else 'GALAT'}")
            anomalies = []
            if fr & 0x2000 or fr & 0x1FFF:
                anomalies.append("IP fragment hai (MF ya offset)")
            if tl > len(d) - off:
                anomalies.append(f"IP total length {tl} > captured {len(d) - off}")
            l4 = d[off + ihl:off + tl]
            if pr == 17:
                ul, uc = struct.unpack(">HH", l4[4:8])
                print(f"  UDP length field   : {ul}   (IP ke hisaab se UDP bytes: {len(l4)})   UDP checksum field: 0x{uc:04x}")
                print(f"  UDP payload        : {max(len(l4) - 8, 0)} bytes")
                if ul != len(l4):
                    anomalies.append(f"UDP length {ul} != IP ke payload {len(l4)}")
                if ul < 8:
                    anomalies.append("UDP length < 8")
                if uc != 0:
                    pseudo = d[off + 12:off + 20] + bytes([0, 17]) + struct.pack(">H", len(l4))
                    print(f"  UDP checksum       : {'sahi' if csum(pseudo + l4) == 0xFFFF else 'GALAT (offload se bhi ho sakta hai)'}")
                pl = l4[8:8 + 48]
            else:
                pl = l4[(l4[12] >> 4) * 4:][:48]
            print(f"  Payload (shuru ke {len(pl)} bytes, hex): {pl.hex(' ')}")
            print(f"  Ajeeb baatein      : {'; '.join(anomalies) if anomalies else 'koi nahi mili'}")
            print(f"  Wireshark me       : frame.number == {n}")
    if not found:
        print("Koi packet match nahi hua.")


if __name__ == "__main__":
    main()
