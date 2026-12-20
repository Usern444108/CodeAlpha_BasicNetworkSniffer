
# Basic Network Sniffer

A Python-based network packet sniffer built using the Scapy library.

## Project Overview

This project captures live network packets and displays useful
information about network communication. It was developed as
part of the CodeAlpha Cybersecurity Internship.

## Features

- Live packet capturing
- Source and destination IP addresses
- TCP, UDP, ICMP and ARP protocol identification
- Source and destination ports
- Packet size information
- Payload preview
- Protocol-based filtering
- Packet capture summary

## Technologies Used

- Python 3
- Scapy
- Ubuntu Linux

## Installation

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
cd CodeAlpha_BasicNetworkSniffer
```

Install dependencies:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

Run the sniffer:

```bash
sudo ./venv/bin/python sniffer.py
```

Capture only TCP traffic:

```bash
sudo ./venv/bin/python sniffer.py -f tcp
```

Capture 20 packets:

```bash
sudo ./venv/bin/python sniffer.py -c 20
```

## Disclaimer

Just for learning and testing on networks you actually own (or have permission to monitor). Don't use this on random Wi-Fi or unauthorized systems.
