#!/usr/bin/env python3
"""
explain_missing.py - arkime_verification_details.csv me jin flows me pcap me Arkime se ZYADA packets hain,
unke packets pcap se nikalkar dikhati hai: IP/TCP/UDP/ICMP header ki jaanch, flags, checksum, lengths.
Isse pata chalta hai ki Arkime (aur Zeek) ne wo packets kyun nahi liye.
Payload (andar ka data) NAHI dikhati, sirf header ki jaankari.

USAGE
  python explain_missing.py "C:\\Users\\P\\Desktop\\pcappapa"
  python explain_missing.py "C:\\Users\\P\\Desktop\\pcappapa" --details "C:\\Users\\P\\Desktop\\arkime\\arkime_verification_details.csv"
  python explain_missing.py "C:\\Users\\P\\Desktop\\pcappapa" --date 10 --hp cdac_hp_3

Report: <details CSV ke saath>\\missing_packets_report.csv
"""
import argparse, csv, datetime, os, re, socket, struct, sys

MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", False), b"\xa1\xb2\xc3\xd4": (">", False),
          b"\x4d\x3c\xb2\xa1": ("<", True), b"\xa1\xb2\x3c\x4d": (">", True)}
FLOW_RE = re.compile(r"^(tcp|udp|icmp|sctp)\s+(\d+\.\d+\.\d+\.\d+)(?::(\d+))?\s+<->\s+(\d+\.\d+\.\d+\.\d+)(?::(\d+))?\s*$")
PNUM = {6: "tcp", 17: "udp", 1: "icmp", 132: "sctp"}
TCPF = [(0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U"), (0x40, "E"), (0x80, "C")]
HDR = ["date", "honeypot", "frame", "time", "src", "sport", "dst", "dport", "proto", "ip_total_len", "captured_ip_bytes",
       "ttl", "ip_id", "fragment", "tcp_flags", "l4_header_len", "payload_len", "ip_csum_ok", "l4_csum_ok",
       "structural_problems", "odd_but_valid", "flow_pcap_packets", "flow_arkime_packets"]


def csum_ok(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF


def key(proto, a, b):
    ends = sorted([a, b], key=lambda x: (x[0], -1 if x[1] is None else x[1]))
    return (proto, ends[0], ends[1])


def analyze(d, off, n, ts, flowinfo, date, hp):
    ihl = (d[off] & 15) * 4
    tl = struct.unpack(">H", d[off + 2:off + 4])[0]
    pr = d[off + 9]
    avail = len(d) - off
    src, dst = socket.inet_ntoa(d[off + 12:off + 16]), socket.inet_ntoa(d[off + 16:off + 20])
    fr = struct.unpack(">H", d[off + 6:off + 8])[0]
    bad, odd = [], []
    if d[off] >> 4 != 4:
        bad.append("IP version 4 nahi")
    if ihl < 20:
        bad.append(f"IP header length {ihl} < 20")
    if tl < ihl:
        bad.append(f"IP total length {tl} < header {ihl}")
    if tl > avail:
        bad.append(f"IP total length {tl} > captured {avail}")
    ip_ok = csum_ok(d[off:off + ihl]) if len(d) >= off + ihl and ihl >= 20 else None
    if ip_ok is False:
        odd.append("IP header checksum galat")
    frag = bool(fr & 0x2000 or fr & 0x1FFF)
    if frag:
        odd.append("fragment")
    end = off + min(tl, avail)
    l4 = d[off + ihl:end]
    sport = dport = None
    flags = ""
    l4hdr = payload = ""
    l4_ok = None
    if pr in (6, 17, 132) and len(l4) >= 4:
        sport, dport = struct.unpack(">HH", l4[:4])
    if pr == 6:
        if len(l4) < 20:
            bad.append(f"TCP header chhota ({len(l4)}B)")
        else:
            doff = (l4[12] >> 4) * 4
            fl = l4[13]
            flags = "".join(c for m, c in TCPF if fl & m) or "NULL"
            l4hdr, payload = doff, max(len(l4) - doff, 0)
            if doff < 20:
                bad.append(f"TCP data offset {doff} < 20")
            elif doff > len(l4):
                bad.append(f"TCP header {doff}B > segment {len(l4)}B")
            if (fl & 0x03) == 0x03:
                odd.append("SYN+FIN")
            if (fl & 0x06) == 0x06:
                odd.append("SYN+RST")
            if fl == 0:
                odd.append("koi flag nahi (NULL)")
            if tl <= avail and not frag:
                pseudo = d[off + 12:off + 20] + bytes([0, 6]) + struct.pack(">H", len(l4))
                l4_ok = csum_ok(pseudo + l4)
    elif pr == 17:
        if len(l4) < 8:
            bad.append(f"UDP header chhota ({len(l4)}B)")
        else:
            ul, uc = struct.unpack(">HH", l4[4:8])
            l4hdr, payload = 8, max(len(l4) - 8, 0)
            if ul < 8:
                bad.append(f"UDP length {ul} < 8")
            elif ul > len(l4):
                bad.append(f"UDP length {ul} > bacha hua {len(l4)}")
            elif ul < len(l4):
                odd.append(f"UDP length {ul} < IP payload {len(l4)}")
            if uc != 0 and tl <= avail and not frag:
                pseudo = d[off + 12:off + 20] + bytes([0, 17]) + struct.pack(">H", len(l4))
                l4_ok = csum_ok(pseudo + l4)
    elif pr == 1:
        if len(l4) < 8:
            bad.append(f"ICMP chhota ({len(l4)}B)")
        else:
            flags = f"type{l4[0]}/code{l4[1]}"
            l4hdr, payload = 8, len(l4) - 8
            if tl <= avail and not frag:
                l4_ok = csum_ok(l4)
    if l4_ok is False:
        odd.append("L4 checksum galat")
    return [date, hp, n, ts, src, sport if sport is not None else "", dst, dport if dport is not None else "",
            PNUM.get(pr, f"proto{pr}"), tl, avail, d[off + 8], struct.unpack(">H", d[off + 4:off + 6])[0],
            "haan" if frag else "nahi", flags, l4hdr, payload, {True: "haan", False: "NAHI", None: "-"}[ip_ok],
            {True: "haan", False: "NAHI", None: "-"}[l4_ok], "; ".join(bad), "; ".join(odd)] + flowinfo


def collect(path, wanted, date, hp, flows=None):
    """pcap padhkar un flows ke packets deta hai jinki key 'wanted' me hai. Return: [(flowkey, row)]"""
    out = []
    with open(path, "rb") as f:
        h = f.read(24)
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
            if len(d) < 34:
                continue
            et, off = struct.unpack(">H", d[12:14])[0], 14
            while et in (0x8100, 0x88A8) and len(d) >= off + 4:
                et, off = struct.unpack(">H", d[off + 2:off + 4])[0], off + 4
            if et != 0x0800 or len(d) < off + 20:
                continue
            pr = d[off + 9]
            if pr not in PNUM:
                continue
            ihl = (d[off] & 15) * 4
            s, dd = socket.inet_ntoa(d[off + 12:off + 16]), socket.inet_ntoa(d[off + 16:off + 20])
            if pr == 1 or len(d) < off + ihl + 4:
                ea, eb = (s, None), (dd, None)
            else:
                sp, dp = struct.unpack(">HH", d[off + ihl:off + ihl + 4])
                ea, eb = (s, sp), (dd, dp)
            k = key(PNUM[pr], ea, eb)
            if k not in wanted:
                continue
            ts = datetime.datetime.fromtimestamp(sec).strftime("%Y-%m-%d %H:%M:%S")
            fi = list(flows[k]) if flows else []
            out.append((k, analyze(d, off, n, ts, fi, date, hp)))
    return out


def expected_missing(rows):
    """Ek flow ke packets (rows) dekhkar batata hai ki Arkime/Zeek ke niyam se kitne packets kam aane chahiye.
    Return: (malformed, orphan_fragments, reassembled_fragments)
       malformed  : header andar se kharab (TCP/UDP/ICMP) -> Arkime corrupt maankar chhodta hai
       orphan     : akela IP fragment jiska baaki hissa nahi aaya -> jud nahi sakta
       reassembled: poore fragments aaye -> n fragment jodkar 1 packet ginta hai (n-1 kam dikhte hain)"""
    mal, groups = 0, {}
    for r in rows:
        if r[13] == "haan":                       # fragment
            groups.setdefault((r[4], r[6], r[12]), []).append(r)
        elif r[19]:                               # structural problem
            mal += 1
    orphan = sum(1 for g in groups.values() if len(g) == 1)
    reasm = sum(len(g) - 1 for g in groups.values() if len(g) > 1)
    return mal, orphan, reasm


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="pcappapa folder")
    ap.add_argument("--details", default=r"C:\Users\P\Desktop\arkime\arkime_verification_details.csv")
    ap.add_argument("--date", nargs="*")
    ap.add_argument("--hp", nargs="*", help="e.g. cdac_hp_3")
    a = ap.parse_args()
    merged = os.path.join(os.path.abspath(a.root), "merged_output")

    want = {}          # (date, hp) -> {flowkey: (pcap, arkime)}
    with open(a.details, newline="", encoding="utf-8") as f:
        for r in list(csv.reader(f))[1:]:
            if len(r) < 7 or r[3] in ("-", ""):
                continue
            date, hp, flow, x, y = r[1], r[2], r[4], r[5], r[6]
            if (a.date and date not in a.date) or (a.hp and hp not in a.hp):
                continue
            m = FLOW_RE.match(flow.strip())
            try:
                x, y = int(x), int(y)
            except ValueError:
                continue
            if not m or x <= y:
                continue
            p, s, sp, d, dp = m.groups()
            k = key(p, (s, int(sp) if sp else None), (d, int(dp) if dp else None))
            want.setdefault((date, hp), {})[k] = (x, y)
    if not want:
        sys.exit("Details CSV me aisa koi flow nahi mila jisme pcap > Arkime ho.")

    rows, reasons = [], {}
    for (date, hp), flows in sorted(want.items(), key=lambda t: (int(t[0][0]), t[0][1])):
        path = os.path.join(merged, f"{date}_{hp}.pcap")
        if not os.path.isfile(path):
            print(f"[{date} {hp}] pcap nahi mili: {path}")
            continue
        print(f"\n[date {date} | {hp}]  {len(flows)} flow(s) me pcap > Arkime")
        for k, row in collect(path, set(flows), date, hp, flows):
            rows.append(row)
            prob = row[19] or "(header theek)"
            for rs in (row[19].split("; ") if row[19] else ["(header theek)"]):
                reasons[rs] = reasons.get(rs, 0) + 1
            fi = flows[k]
            print(f"   frame {row[2]:>8} {row[3]} {row[8]:4} {row[4]}:{row[5]} -> {row[6]}:{row[7]}  flags {row[14] or '-'}"
                  f"  payload {row[16]}B  [flow: pcap {fi[0]} / arkime {fi[1]}]")
            print(f"{'':12}structural: {prob}   |   odd: {row[20] or '-'}   |   ip_csum {row[17]}  l4_csum {row[18]}")

    outp = os.path.join(os.path.dirname(os.path.abspath(a.details)), "missing_packets_report.csv")
    with open(outp, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(HDR)
        w.writerows(rows)
    print(f"\nKul packets dikhaye: {len(rows)}")
    print("Structural problems ki ginti:")
    for k, v in sorted(reasons.items(), key=lambda t: -t[1]):
        print(f"   {v:>5}  {k}")
    print(f"\nReport: {outp}")


if __name__ == "__main__":
    main()
