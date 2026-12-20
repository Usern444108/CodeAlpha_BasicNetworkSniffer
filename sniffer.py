
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, Raw
from datetime import datetime
import argparse
import sys


packet_count = 0


def get_protocol(packet):

    if packet.haslayer(TCP):
        return "TCP"

    elif packet.haslayer(UDP):
        return "UDP"

    elif packet.haslayer(ICMP):
        return "ICMP"

    elif packet.haslayer(ARP):
        return "ARP"

    elif packet.haslayer(IPv6):
        return "IPv6"

    elif packet.haslayer(IP):
        return "IP"

    return "OTHER"


def get_ip_addresses(packet):

    if packet.haslayer(IP):
        source = packet[IP].src
        destination = packet[IP].dst

    elif packet.haslayer(IPv6):
        source = packet[IPv6].src
        destination = packet[IPv6].dst

    elif packet.haslayer(ARP):
        source = packet[ARP].psrc
        destination = packet[ARP].pdst

    else:
        source = "Unknown"
        destination = "Unknown"

    return source, destination


def get_ports(packet):

    if packet.haslayer(TCP):
        return packet[TCP].sport, packet[TCP].dport

    elif packet.haslayer(UDP):
        return packet[UDP].sport, packet[UDP].dport

    return "-", "-"


def get_payload(packet):

    if packet.haslayer(Raw):

        data = bytes(packet[Raw].load)

        preview = "".join(
            chr(byte) if 32 <= byte <= 126 else "."
            for byte in data[:80]
        )

        return preview if preview else "No readable data"

    return "No payload available"


def analyze_packet(packet):

    global packet_count

    packet_count += 1

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    protocol = get_protocol(packet)

    source, destination = get_ip_addresses(packet)

    source_port, destination_port = get_ports(packet)

    packet_size = len(packet)

    payload = get_payload(packet)

    print("\n" + "=" * 65)

    print(f"Packet Number     : {packet_count}")
    print(f"Timestamp         : {timestamp}")
    print(f"Protocol          : {protocol}")

    print(f"Source IP         : {source}")
    print(f"Destination IP    : {destination}")

    print(f"Source Port       : {source_port}")
    print(f"Destination Port  : {destination_port}")

    print(f"Packet Size       : {packet_size} bytes")

    print(f"Payload Preview   : {payload}")

    print("=" * 65)


def start_sniffer(interface, packet_limit, protocol_filter):

    print("\n" + "-" * 50)
    print("         BASIC NETWORK SNIFFER")
    print("-" * 50)

    print(f"Interface       : {interface or 'Default'}")
    print(f"Packet Limit    : {packet_limit or 'Unlimited'}")
    print(f"Protocol Filter : {protocol_filter or 'All'}")

    print("\nStarting packet capture...")
    print("Press CTRL+C to stop capturing.\n")

    try:

        sniff(
            iface=interface,
            prn=analyze_packet,
            count=packet_limit,
            filter=protocol_filter,
            store=False
        )

    except KeyboardInterrupt:

        print("\n\nPacket capturing stopped.")

    except PermissionError:

        print("\nPermission denied. Run with sudo.")

    except Exception as error:

        print(f"\nAn error occurred: {error}")

    finally:

        print("\n" + "-" * 50)
        print("             CAPTURE SUMMARY")
        print("-" * 50)

        print(f"Total Packets Captured: {packet_count}")

        print("-" * 50)


def main():

    parser = argparse.ArgumentParser(
        description="A simple Python-based network packet sniffer"
    )

    parser.add_argument(
        "-i", "--interface",
        help="Network interface to monitor"
    )

    parser.add_argument(
        "-c", "--count",
        type=int,
        default=0,
        help="Number of packets to capture"
    )

    parser.add_argument(
        "-f", "--filter",
        default="",
        help="BPF filter such as tcp, udp or icmp"
    )

    args = parser.parse_args()

    start_sniffer(
        args.interface,
        args.count,
        args.filter
    )


if __name__ == "__main__":
    main()
