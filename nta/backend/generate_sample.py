"""Generate a synthetic demo capture (benign traffic + scan + odd DNS + repeated SYNs)."""
import random, string, sys
from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, wrpcap

def make_sample(path):
    random.seed(7); pk = []; t = [1700000000.0]
    def put(p): t[0] += random.uniform(0.01, 0.2); p.time = t[0]; pk.append(p)
    cli, dns, scanner, web = "192.168.1.10", "192.168.1.1", "192.168.1.99", "142.250.190.78"
    for dom in ["google.com", "github.com", "wikipedia.org", "linkedin.com"] * 2:
        put(IP(src=cli, dst=dns)/UDP(sport=40000, dport=53)/DNS(rd=1, qd=DNSQR(qname=dom)))
        put(IP(src=dns, dst=cli)/UDP(sport=53, dport=40000)/DNS(qr=1, qd=DNSQR(qname=dom), an=DNSRR(rrname=dom, rdata=web)))
    for i in range(30):
        sp = 50000 + i
        put(IP(src=cli, dst=web)/TCP(sport=sp, dport=443, flags="S"))
        put(IP(src=web, dst=cli)/TCP(sport=443, dport=sp, flags="SA"))
        put(IP(src=cli, dst=web)/TCP(sport=sp, dport=443, flags="A"))
    for port in range(1, 61):
        put(IP(src=scanner, dst=cli)/TCP(sport=44444, dport=port, flags="S"))
        if port in (22, 80): put(IP(src=cli, dst=scanner)/TCP(sport=port, dport=44444, flags="SA"))
        else: put(IP(src=cli, dst=scanner)/TCP(sport=port, dport=44444, flags="RA"))
    for _ in range(8):
        dom = "".join(random.choices(string.ascii_lowercase + string.digits, k=22)) + ".xyz"
        put(IP(src=cli, dst=dns)/UDP(sport=41000, dport=53)/DNS(rd=1, qd=DNSQR(qname=dom)))
        put(IP(src=dns, dst=cli)/UDP(sport=53, dport=41000)/DNS(qr=1, rcode=3, qd=DNSQR(qname=dom)))
    for _ in range(9):
        put(IP(src=cli, dst="203.0.113.9")/TCP(sport=51000, dport=4444, flags="S"))
    for i in range(5): put(IP(src=cli, dst=dns)/ICMP(id=i))
    wrpcap(path, pk)

if __name__ == "__main__":
    make_sample(sys.argv[1] if len(sys.argv) > 1 else "../samples/demo.pcap"); print("written")
