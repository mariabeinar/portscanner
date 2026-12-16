# Network Discovery & Port Scanner

A network discovery and port scanning tool developed in Python using Scapy. The project implements three scanning techniques — TCP SYN, UDP, and XMAS — to analyze network ports and interpret packet responses.

Nmap served as a technical reference throughout development, providing a basis for studying scanning techniques, understanding network responses, and comparing different approaches to port scanning.

## Features

- **TCP SYN Scan:** analyzes TCP ports by sending SYN packets and interpreting responses.
- **UDP Scan:** investigates UDP ports and classifies responses, including open, closed, and filtered states.
- **XMAS Scan:** analyzes TCP ports using packets with FIN, PSH, and URG flags.
- **Ping Sweep:** discovers active hosts in a network range (up to /22) using ICMP echo requests.
- **Target Input:** accepts IPv4 addresses, domain names, URLs, and network ranges in CIDR notation (up to /24).
- **Port Selection:** supports individual ports and custom port ranges.
- **Parallel Execution:** uses Python's `ThreadPoolExecutor` to execute port scanning tasks concurrently.
- **Interactive CLI:** provides a menu-driven interface for selecting scanning techniques and configuring targets.
- **Keyboard Interrupt Handling:** allows users to interrupt scanner execution using `Ctrl + C`.

## Technologies

- Python 3
- Scapy
- ThreadPoolExecutor (Python Standard Library)

## Installation

Clone the repository:

```bash
git clone https://github.com/mariabeinar/scapy-network-scanner.git
```

Navigate to the project directory:

```bash
cd scapy-network-scanner
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the application with the required privileges for packet transmission and capture:

```bash
sudo python3 main.py
```

Follow the interactive menu to:

1. Select a scanning technique (SYN, UDP, XMAS, or all scans) or the ping sweep.
2. Enter the target IP address, domain name, URL, or network range (CIDR).
3. Specify individual ports or a custom port range.
4. Analyze the scan results.

## Learning Objectives

This project was developed as a hands-on learning experience focused on:

- Understanding TCP/IP protocols and network communication.
- Learning packet creation, transmission, and analysis with Scapy.
- Exploring TCP and UDP port scanning techniques.
- Understanding how different network responses indicate port states.
- Applying concurrent execution in Python.
- Improving modular programming and code organization.
- Studying existing network scanning tools, particularly Nmap, as technical references.

## Future Improvements

The following features are planned for future versions:

- [ ] **IPv6 Support:** extend target validation and scanning capabilities to IPv6 addresses and networks.
- [ ] **TCP Timestamp Analysis:** explore TCP timestamp options in SYN scan responses as an additional packet analysis mechanism.
- [ ] **Additional Host Discovery Methods:** expand host discovery capabilities with techniques such as ARP scanning.
- [ ] **Better Service Detection:** identify services and protocols running on open ports.
- [ ] **Enhanced Port Classification:** provide more detailed analysis and classification of open, closed, and filtered ports.
- [ ] **Improved Error Handling:** implement more comprehensive exception handling for invalid targets, network errors, and scanning failures.

## References

- [Scapy Documentation](https://scapy.readthedocs.io/)
- [Nmap Documentation](https://nmap.org/book/man.html)
- [Python Documentation](https://docs.python.org/3/)

## Disclaimer

This project was developed for educational purposes and cybersecurity learning. It should only be used on networks and systems owned by the user or where explicit authorization for testing has been granted.
# portscanner
