import ipaddress
from scapy.all import IP, ICMP, sr

def run_ping_sweep():
    try:
        network = ipaddress.IPv4Network(input("Enter the network (CIDR): ").strip(), strict=False)
    except ValueError:
        print("[!] Invalid network. Example: 192.168.0.0/24")
        return

    if network.num_addresses > 1024:
        print("[!] Network too large. Use /22 or smaller.")
        return
    
    packet = IP(dst=[str(host) for host in network.hosts()]) / ICMP()
    answered, _ = sr(packet, timeout=2, retry=1, verbose=0)

    rows = []
    for _, response in answered:
        if response.haslayer(ICMP) and response[ICMP].type == 0:
            print(f"{response[IP].src}: up")
            rows.append({"scan": "PING", "ip": response[IP].src, "status": "up"})

    print(f"\n[*] Hosts that replied: {len(rows)}")