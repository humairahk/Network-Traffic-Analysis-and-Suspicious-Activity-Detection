"""PCAP analysis + rule-based suspicious activity indicators.
Findings are investigation indicators, NOT proof of malicious activity."""
import math, ipaddress
from collections import Counter, defaultdict
from scapy.all import PcapReader, IP, TCP, UDP, ICMP, DNS, DNSQR

COMMON_PORTS = {20, 21, 22, 25, 53, 80, 123, 143, 443, 465, 587, 993, 995, 8080, 8443}
T = dict(scan_ports=15, sweep_hosts=10, repeat_syn=5, dns_entropy=3.6, dns_len=12,
         nxdomain=8, txt=5, icmp=20, talker_share=0.6, odd_port_pkts=10)

def entropy(s):
    c, n = Counter(s), len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values()) if n else 0.0

def is_private(ip):
    try: return ipaddress.ip_address(ip).is_private
    except ValueError: return False

def label(p):
    if p.haslayer(DNS): return "DNS"
    if p.haslayer(TCP):
        ports = {p[TCP].sport, p[TCP].dport}
        return "HTTP" if 80 in ports else "HTTPS/TLS" if 443 in ports else "TCP"
    if p.haslayer(UDP): return "UDP"
    if p.haslayer(ICMP): return "ICMP"
    return "Other"

def analyze(path):
    protos, src_pk, dst_pk, src_by, convs = Counter(), Counter(), Counter(), Counter(), Counter()
    times, total, size = [], 0, 0
    syns, answered = Counter(), set()
    dns_q, nx, txt = Counter(), Counter(), Counter()
    icmp_echo, odd = Counter(), Counter()
    flags = Counter()
    with PcapReader(path) as rd:
        for p in rd:
            total += 1; ln = len(p); size += ln
            times.append(float(p.time)); protos[label(p)] += 1
            if not p.haslayer(IP): continue
            s, d = p[IP].src, p[IP].dst
            src_pk[s] += 1; dst_pk[d] += 1; src_by[s] += ln; convs[(s, d)] += 1
            if p.haslayer(TCP):
                t = p[TCP]; f = int(t.flags)
                for bit, name in ((2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST"), (8, "PSH")):
                    if f & bit: flags[name] += 1
                if f & 2 and not f & 16:
                    syns[(s, d, t.dport)] += 1
                    if is_private(s) and not is_private(d) and t.dport not in COMMON_PORTS:
                        odd[(s, d, t.dport)] += 1
                elif f & 18 == 18: answered.add((d, s, t.sport))
            if p.haslayer(ICMP) and p[ICMP].type == 8: icmp_echo[s] += 1
            if p.haslayer(DNS):
                dn = p[DNS]
                if dn.qr == 0 and dn.qd:
                    q = dn.qd.qname.decode(errors="ignore").rstrip("."); dns_q[(s, q)] += 1
                    if dn.qd.qtype == 16: txt[s] += 1
                elif dn.qr == 1 and dn.rcode == 3 and dn.qd:
                    nx[d] += 1

    findings = []
    def add(sev, title, detail, ev): findings.append(dict(severity=sev, title=title, detail=detail, evidence=ev))

    un = defaultdict(lambda: dict(n=0, ports=set(), hosts=set()))
    for (s, d, dp), c in syns.items():
        if (s, d, dp) in answered: continue
        u = un[s]; u["n"] += c; u["ports"].add(dp); u["hosts"].add(d)
        if c >= T["repeat_syn"]:
            add("Medium", "Repeated connection attempts",
                f"{s} sent {c} SYN packets to {d}:{dp} with no SYN-ACK reply.",
                "Possible blocked service, brute force or beaconing. Check firewall logs.")
    for s, u in un.items():
        if len(u["ports"]) >= T["scan_ports"]:
            add("High", "Possible port scan",
                f"{s} sent {u['n']} unanswered SYNs across {len(u['ports'])} ports on {len(u['hosts'])} host(s).",
                "Wireshark filter: tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == " + s)
        elif len(u["hosts"]) >= T["sweep_hosts"]:
            add("Medium", "Possible host sweep",
                f"{s} probed {len(u['hosts'])} hosts without replies.", "Check for lateral movement/recon.")
    seen = set()
    for (s, q), c in dns_q.items():
        lab = q.split(".")[0]
        if len(lab) >= T["dns_len"] and entropy(lab) >= T["dns_entropy"] and q not in seen:
            seen.add(q)
            add("Medium", "High-entropy DNS name",
                f"{s} queried '{q}' (entropy {entropy(lab):.2f}).",
                "Random-looking names can indicate DGA malware or DNS tunneling.")
    for s, c in nx.items():
        if c >= T["nxdomain"]:
            add("Medium", "Many NXDOMAIN responses", f"{s} received {c} 'name does not exist' replies.",
                "Typical of DGA activity or misconfiguration.")
    for s, c in txt.items():
        if c >= T["txt"]:
            add("Low", "Frequent DNS TXT queries", f"{s} sent {c} TXT queries.", "TXT is often abused for tunneling.")
    for s, c in icmp_echo.items():
        if c >= T["icmp"]: add("Low", "ICMP echo flood/sweep", f"{s} sent {c} echo requests.", "Check for ping sweep.")
    for (s, d, dp), c in odd.items():
        if c >= T["odd_port_pkts"]:
            add("Low", "Unexpected outbound connection", f"Internal {s} repeatedly connecting to public {d}:{dp}.",
                "Uncommon destination port; verify the application.")
    tot_b = sum(src_by.values()) or 1
    if src_by and total >= 500:
        s, b = src_by.most_common(1)[0]
        if b / tot_b >= T["talker_share"]:
            add("Low", "Unusual traffic volume", f"{s} accounts for {b / tot_b:.0%} of bytes.", "Verify downloads/backups.")
    order = {"High": 0, "Medium": 1, "Low": 2}
    findings.sort(key=lambda f: order[f["severity"]])

    timeline = []
    if times:
        t0, t1 = min(times), max(times); n = 60 if t1 > t0 else 1
        w = (t1 - t0) / n or 1; b = [0] * n
        for t in times: b[min(int((t - t0) / w), n - 1)] += 1
        timeline = b
    top = lambda c, k=8: [dict(key=a, count=v) for a, v in c.most_common(k)]
    return dict(
        summary=dict(packets=total, bytes=size, duration=round(max(times) - min(times), 2) if times else 0,
                     unique_ips=len(set(src_pk) | set(dst_pk)), findings=len(findings)),
        protocols=top(protos), tcp_flags=top(flags), top_sources=top(src_pk), top_destinations=top(dst_pk),
        conversations=[dict(key=f"{a} → {b}", count=v) for (a, b), v in convs.most_common(8)],
        dns=[dict(key=f"{q}  (from {s})", count=v) for (s, q), v in sorted(dns_q.items(), key=lambda x: -x[1])[:15]],
        timeline=timeline, findings=findings,
        disclaimer="These are investigation indicators, not proof of malicious activity.")
