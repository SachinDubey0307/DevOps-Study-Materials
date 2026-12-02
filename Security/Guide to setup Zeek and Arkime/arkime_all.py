#!/usr/bin/env python3
"""
arkime_all.py - merged_output ki har pcap ko Arkime me import karti hai aur har ek ka poora hisaab milati hai.

Har (date, honeypot) ke liye:
   1) Arkime me import (agar us tag ke sessions pehle se nahi hain) -> 'pstats' ginti padhti hai
   2) pcap se khud padha hua hisaab, Zeek conn.log ka hisaab, Arkime ka hisaab (packets + flows) milati hai
   3) PASS / REVIEW batati hai aur CSV report banati hai

Zaroori: verify_arkime.py aur flow_compare.py isi folder me hon. Docker Desktop + Arkime compose (opensearch chalu).
Dedup band honi chahiye (docker-compose.yml me ARKIME__enablePacketDedup=false).

USAGE
  python arkime_all.py "C:\\Users\\P\\Desktop\\pcappapa"
  python arkime_all.py "C:\\Users\\P\\Desktop\\pcappapa" --date 10 --hp 1 2
  python arkime_all.py "C:\\Users\\P\\Desktop\\pcappapa" --skip-import        # sirf hisaab milao
  python arkime_all.py "C:\\Users\\P\\Desktop\\pcappapa" --compose "C:\\Users\\P\\Desktop\\arkime"

Report:  <compose folder>\\arkime_verification_summary.csv   aur   arkime_verification_details.csv
Import logs: <compose folder>\\import_logs\\<naam>.log
"""
import argparse, csv, datetime, os, re, subprocess, sys

import explain_missing as E
import flow_compare as F
import verify_arkime as V

NAME_RE = re.compile(r"^(\d+)_(cdac_hp_(\d+))\.pcap$", re.I)
PSTATS_RE = re.compile(r"pstats:\s*([0-9/]+)")
SUMMARY_HDR = ["run_time", "date", "honeypot", "pcap_frames", "pcap_ip_packets", "pcap_non_ip", "zeek_packets",
               "arkime_packets", "arkime_sessions", "ps_processed", "ps_ip_dropped", "ps_overload", "ps_corrupt",
               "ps_unknown", "ps_ipport_dropped", "ps_dup_dropped", "missing_in_arkime", "extra_in_arkime",
               "diff_flows", "status", "notes", "explained_malformed", "explained_orphan_fragment",
               "explained_reassembled_fragment", "unexplained_missing"]
DETAIL_HDR = ["run_time", "date", "honeypot", "protocol", "flow", "pcap_packets", "arkime_packets", "missing_packets",
              "verdict", "pcap_frame_numbers"]


def upsert(path, header, rows, key_n=3):
    old = []
    if os.path.isfile(path):
        with open(path, newline="", encoding="utf-8") as f:
            old = list(csv.reader(f))[1:]
    keys = {tuple(r[1:key_n]) for r in rows}
    old = [r + [""] * (len(header) - len(r)) for r in old if tuple(r[1:key_n]) not in keys]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(old + rows)


def os_count(base, tags):
    req = V.urllib.request.Request(base.rstrip("/") + "/arkime_sessions3-*/_count",
                                   data=V.json.dumps({"query": {"bool": {"filter": [{"term": {"tags": t}} for t in tags]}}}).encode(),
                                   headers={"Content-Type": "application/json"})
    with V.urllib.request.urlopen(req, timeout=60) as r:
        return V.json.load(r)["count"]


def do_import(compose_dir, name, tags, os_internal, logdir):
    cmd = ["docker", "compose", "run", "--rm", "-T", "capture", "/opt/arkime/bin/docker.sh", "capture",
           "--wait-for-db", os_internal, "-r", f"/data/{name}", "--copy"]
    for t in tags:
        cmd += ["-t", t]
    r = subprocess.run(cmd, cwd=compose_dir, capture_output=True, text=True, errors="replace")
    out = (r.stdout or "") + (r.stderr or "")
    os.makedirs(logdir, exist_ok=True)
    with open(os.path.join(logdir, name + ".log"), "w", encoding="utf-8") as f:
        f.write(out)
    m = PSTATS_RE.findall(out)
    if r.returncode != 0 or not m:
        return None, out[-600:]
    return [int(x) for x in m[-1].split("/")], ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="pcappapa folder (jisme merged_output hai)")
    ap.add_argument("--date", nargs="*")
    ap.add_argument("--hp", nargs="*", help="honeypot number(s), e.g. 1 3 17")
    ap.add_argument("--compose", default=r"C:\Users\P\Desktop\arkime", help="Arkime docker-compose folder")
    ap.add_argument("--os", default="http://localhost:9200", help="OpenSearch URL (Windows se)")
    ap.add_argument("--os-internal", default="http://opensearch:9200", help="OpenSearch URL (container ke andar se)")
    ap.add_argument("--skip-import", action="store_true", help="import mat karo, sirf hisaab milao")
    a = ap.parse_args()

    merged = os.path.join(os.path.abspath(a.root), "merged_output")
    jobs = []
    for fn in sorted(os.listdir(merged), key=lambda s: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", s)]):
        m = NAME_RE.match(fn)
        if not m:
            continue
        d, hp, num = m.group(1), m.group(2).lower(), m.group(3)
        if a.date and d not in a.date:
            continue
        if a.hp and num not in a.hp:
            continue
        jobs.append((fn, d, hp, num))
    if not jobs:
        sys.exit("Koi matching pcap nahi mili.")

    logdir = os.path.join(a.compose, "import_logs")
    sum_path = os.path.join(a.compose, "arkime_verification_summary.csv")
    det_path = os.path.join(a.compose, "arkime_verification_details.csv")
    print(f"Merged: {merged}\nJobs  : {len(jobs)}\n")
    sums, dets = [], []
    for fn, d, hp, num in jobs:
        tags = [f"date{d}", f"hp{num}"]
        pcap = os.path.join(merged, fn)
        conn = os.path.join(merged, "zeek_logs", d, hp, "conn.log")
        notes, ps = [], None
        print(f"[date {d} | {hp}]  tags {tags}  ({os.path.getsize(pcap) / 1048576:.1f} MB)")
        have = os_count(a.os, tags)
        if a.skip_import:
            notes.append("import skip (--skip-import)")
        elif have:
            print(f"   Arkime me pehle se {have:,} sessions hain -> import nahi, sirf hisaab")
            notes.append("pehle se import tha; pstats nahi")
        else:
            print("   import chal raha hai ...")
            ps, err = do_import(a.compose, fn, tags, a.os_internal, logdir)
            if ps is None:
                print("   [FAIL] import fail:\n   " + err.replace("\n", "\n   "))
                failrow = [datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), d, hp] + [""] * 16 + \
                          ["IMPORT FAIL", err[-200:].replace("\n", " ")]
                sums.append(failrow)
                upsert(sum_path, SUMMARY_HDR, [failrow])
                continue
            print(f"   pstats: {'/'.join(map(str, ps))}")
        if not os.path.isfile(conn):
            notes.append("Zeek conn.log nahi mila")
        print("   hisaab ...")
        p = V.scan_pcap(pcap)
        ip = p["ip4"] + p["ip6"]
        non_ip = p["frames"] - ip
        z = V.scan_zeek(conn) if os.path.isfile(conn) else {"rows": 0, "pkts": 0}
        k = V.scan_arkime(a.os, tags)
        P, _ = F.pcap_flows(pcap)
        A, _ = F.arkime_flows(a.os, tags)
        diffs = [(kk, P.get(kk, 0), A.get(kk, 0)) for kk in set(P) | set(A) if P.get(kk, 0) != A.get(kk, 0)]
        missing = sum(max(x - y, 0) for _, x, y in diffs)
        extra = sum(max(y - x, 0) for _, x, y in diffs)
        # har kam-packet wale flow ka karan pcap ke packets dekhkar nikalo
        lost = {kk: (x, y) for kk, x, y in diffs if x > y}
        rows_by = {}
        if lost:
            for kk, row in E.collect(pcap, set(lost), d, hp, lost):
                rows_by.setdefault(kk, []).append(row)
        verdict, frames = {}, {}
        c_mal = c_orph = c_reasm = unexpl = 0
        for kk, x, y in diffs:
            if y > x:
                verdict[kk], frames[kk] = f"EXTRA: Arkime me {y - x} packet zyada", ""
                continue
            rs = rows_by.get(kk, [])
            mal, orph, reasm = E.expected_missing(rs)
            frames[kk] = " ".join(str(r[2]) for r in rs)
            if mal + orph + reasm == x - y:
                parts = []
                if mal:
                    parts.append(f"{mal} malformed ({'; '.join(sorted({r[19] for r in rs if r[19]}))})")
                if orph:
                    parts.append(f"{orph} orphan IP fragment (baaki tukde pcap me hain hi nahi)")
                if reasm:
                    parts.append(f"{reasm} fragment jodkar ginti me kam (reassembly)")
                verdict[kk] = "EXPLAINED: " + " + ".join(parts)
                c_mal, c_orph, c_reasm = c_mal + mal, c_orph + orph, c_reasm + reasm
            else:
                verdict[kk] = f"UNEXPLAINED: {x - y} kam, par pcap se {mal + orph + reasm} ka karan mila"
                unexpl += x - y
        expl = c_mal + c_orph + c_reasm
        zgap = ip - z["pkts"]
        ok_zeek = (0 <= zgap <= expl) if os.path.isfile(conn) else None   # Zeek bhi unhi explained packets ko chhodta hai
        status = "PASS"
        if ok_zeek is False:
            status = "REVIEW"
            notes.append(f"Zeek packets {z['pkts']:,} vs pcap IP {ip:,}: fark {zgap} explained packets ({expl}) se match nahi")
        if extra:
            status = "REVIEW"
            notes.append(f"Arkime me {extra} packets zyada")
        if unexpl:
            status = "REVIEW"
            notes.append(f"{unexpl} missing packets ka karan nahi mila")
        if missing and not unexpl:
            notes.append(f"{missing} packets Arkime me nahi, sab explained: malformed {c_mal}, orphan fragment {c_orph}, "
                         f"reassembled fragment {c_reasm} (sab pcap me maujood)")
        if ps:
            if ps[6] != 0:
                status = "REVIEW"
                notes.append(f"dedup ne {ps[6]} packets hataye (dedup band hai?)")
            pgap = p["frames"] - sum(ps)
            if pgap != c_orph + c_reasm:
                status = "REVIEW"
                notes.append(f"pstats ka jod {sum(ps):,} vs pcap frames {p['frames']:,}: fark {pgap}, par fragment wale {c_orph + c_reasm}")
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        row = [ts, d, hp, p["frames"], ip, non_ip, z["pkts"], k["pkts"], k["sessions"]] + (ps or [""] * 7) + \
              [missing, extra, len(diffs), status, "; ".join(notes), c_mal, c_orph, c_reasm, unexpl]
        sums.append(row)
        for kk, x, y in sorted(diffs, key=lambda t: -abs(t[1] - t[2]))[:200]:
            dets.append([ts, d, hp, kk[0], F.fmt(kk), x, y, max(x - y, 0), verdict[kk], frames[kk]])
        print(f"   pcap IP {ip:,} | Zeek {z['pkts']:,} | Arkime {k['pkts']:,} | fark flows {len(diffs)} "
              f"(kam {missing}, zyada {extra}, unexplained {unexpl}) -> {status}\n")
        upsert(sum_path, SUMMARY_HDR, [row])
        upsert(det_path, DETAIL_HDR, [r for r in dets if r[1] == d and r[2] == hp] or [[ts, d, hp, "-", "koi fark nahi", "", "", 0, "PASS", ""]], key_n=3)
    print(f"Summary: {sum_path}\nDetails: {det_path}\nDone.")


if __name__ == "__main__":
    main()
