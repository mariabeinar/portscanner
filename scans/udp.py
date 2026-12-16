import random
from scapy.all import IP, UDP, ICMP, DNS, DNSQR, NTP, sr1

def udp_scan(target, port):
    source_port = random.randint(49152, 65535)
    packet = IP(dst=target) / UDP(sport=source_port, dport=port)

    if port == 53:
        packet = packet / DNS(rd=1, qd=DNSQR(qname="example.com"))
    elif port == 123:
        packet = packet / NTP()

    response = sr1(packet, timeout=2, retry=2, verbose=0)

    if response is None:
        return "open|filtered"

    if response.haslayer(ICMP) and response[ICMP].type == 3:
        if response[ICMP].code == 3:
            return "closed"
        if response[ICMP].code in [0, 1, 2, 9, 10, 13]:
            return "filtered"

    elif response.haslayer(UDP):
        return "open"

    return "unknown"