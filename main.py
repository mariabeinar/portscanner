import ipaddress
import os
import re
import socket
from urllib.parse import urlsplit

from scans.syn import syn_scan
from scans.udp import udp_scan
from scans.xmas import xmas_scan
from pingsweep import run_ping_sweep
from threads import run_in_parallel


def banner():
    print("""
---------------------------------------------------
                  PORT SCANNER
                SYN | UDP | XMAS
---------------------------------------------------

SELECT AN OPTION:
[0] EXIT
[1] SYN SCAN
[2] UDP SCAN
[3] XMAS SCAN
[4] ALL SCANS
[5] PING SWEEP (NETWORK RANGE)
""")


def choose_option():
    option = input("Option: ").strip()

    if option == '0':
        print("[*] Shutting down scanner...")
        return option

    elif option in ['1', '2', '3', '4', '5']:
        return option

    else:
        print("[!] Invalid option.")
        return None


def validate_network_range(text):

    try:
        network = ipaddress.IPv4Network(text, strict=False)

    except ValueError:
        print("[!] Invalid target. Example: 192.168.0.0/24")
        return None

    if network.num_addresses > 256:
        print("[!] Network too large. Use /24 or smaller.")
        return None

    ips = [str(ip) for ip in network.hosts()]
    print(f"[*] Target type: NETWORK ({len(ips)} hosts)")

    return {"target": text, "ips": ips, "url_port": None}


def validate_target():

    original_target = input("Enter the target IP, domain or URL : ").strip()

    if not original_target:
        print("[!] Empty input. Enter an IP, domain, or URL.")
        return None

    if re.match(r"https?(:(?!//)|//)", original_target, re.IGNORECASE):
        print("[!] Malformed URL.")
        return None

    if "://" not in original_target and "/" in original_target.rstrip("/"):
        return validate_network_range(original_target)

    try:
        target = original_target

        if "://" not in target:
            target = "//" + target

        parts = urlsplit(target)

        host = parts.hostname
        url_port = parts.port

        if host is None:
            print("[!] Invalid target.")
            return None

        if parts.scheme and parts.scheme not in ['http', 'https']:
            print("[!] Only HTTP and HTTPS URLs are supported.")
            return None
        
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", host):
            print("[!] Invalid hostname.")
            return None

        if url_port is not None and not 1 <= url_port <= 65535:
            print("[!] Invalid URL port.")
            return None

        try:
            ip = str(ipaddress.IPv4Address(host))
            print("[*] Target type: IP")

            try:
                hostname = socket.gethostbyaddr(ip)[0]
                print(f"[*] Associated hostname: {hostname}")

            except (socket.herror, socket.gaierror):
                print("[*] No hostname associated with this IP was found.")

        except ipaddress.AddressValueError:

            if re.fullmatch(r"[0-9.]+", host):
                print("[!] Invalid IP address.")
                return None

            print("[*] Target type: DOMAIN")

            try:
                ip = socket.gethostbyname(host)
                print(f"[*] Resolved address: {host} -> {ip}")

            except socket.gaierror:
                print("[!] Unable to resolve domain.")
                return None

        return {
            "target": original_target,
            "ips": [ip],
            "url_port": url_port
        }

    except ValueError:
        print("[!] Invalid URL or port.")
        return None


def collect_ports():

    print("""
How would you like to specify the ports?

[1] Port range
[2] Specific ports
""")

    port_option = input("Option: ").strip()

    if port_option == '1':

        start_port = input("Enter the starting port: ").strip()
        end_port = input("Enter the ending port: ").strip()

        if start_port.isdecimal() and end_port.isdecimal() and 1 <= int(start_port) <= int(end_port) <= 65535:
            return list(range(int(start_port), int(end_port) + 1))

        else:
            print("[!] Invalid port range.")
            return None

    elif port_option == '2':

        entries = input(
            "Enter ports separated by commas: ").split(",")

        entries = [port.strip() for port in entries]

        if all(port.isdecimal() and 1 <= int(port) <= 65535 for port in entries):
            return list(
                dict.fromkeys(int(port) for port in entries)
            )

        else:
            print("[!] Invalid port(s).")
            return None

    else:
        print("[!] Invalid option.")
        return None

def run_scan(option, target, ports):

    print(f"""
===================================================
                  SCAN RESULTS
===================================================
Target: {target['target']}
Total hosts: {len(target['ips'])}
Total ports: {len(ports)}
===================================================
""")

    if option == '1':
        scans = [("SYN", syn_scan)]

    elif option == '2':
        scans = [("UDP", udp_scan)]

    elif option == '3':
        scans = [("XMAS", xmas_scan)]

    else:
        scans = [("SYN", syn_scan), ("UDP", udp_scan), ("XMAS", xmas_scan)]

    for scan_target in target["ips"]:

        print(f"\nHost: {scan_target}")

        for scan_name, scan_function in scans:

            print(f"\n{scan_name} SCAN")

            protocol = "udp" if scan_name == "UDP" else "tcp"

            results = run_in_parallel(scan_function, scan_target, ports)

            for port, result in results:
                print(f"Port {port}/{protocol}: {result}")


def return_menu():

    print("""
--------------------------------------------
              SCAN COMPLETED!
--------------------------------------------

[1] RETURN TO MAIN MENU
[0] EXIT SCANNER
""")

    while True:

        answer = input("Option: ").strip()

        if answer == '1':
            return True

        elif answer == '0':
            print("[*] Shutting down scanner...")
            return False

        else:
            print("[!] Invalid option. Please try again.")


def main():

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[!] Run this scanner as root (sudo).")
        return

    while True:

        banner()

        option = None

        while option is None:
            option = choose_option()

        if option == '0':
            break

        if option == '5':
            run_ping_sweep()

            if not return_menu():
                break

            continue

        target = None

        while target is None:
            target = validate_target()

        ports = None

        while ports is None:
            ports = collect_ports()

        if target["url_port"] is not None:

            if target["url_port"] not in ports:
                ports.append(target["url_port"])

            print(
                f"[*] URL port included: {target['url_port']}"
            )

        run_scan(option, target, ports)

        if not return_menu():
            break


if __name__ == "__main__":

    try:
        main()

    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user.")
        print("[*] Shutting down scanner...")