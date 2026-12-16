import random
from scapy.all import IP, TCP, ICMP, sr1

def xmas_scan(target, port):
    source_port = random.randint(49152, 65535)
    packet = IP(dst=target) / TCP(sport=source_port, dport=port, flags="FPU")
    response = sr1(packet, timeout=1, retry=2, verbose=0)

    if response is None:
        return "open|filtered"

    if response.haslayer(TCP) and "R" in response[TCP].flags:
        return "closed"
    
    if response.haslayer(ICMP) and response[ICMP].type == 3 and response[ICMP].code in [0, 1, 2, 3, 9, 10, 13]:
            return "filtered"

    return "unknown"