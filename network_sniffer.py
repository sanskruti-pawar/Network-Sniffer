import datetime
import socket
from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

packet_count = 0
log_file = "packet_log.txt"

def get_protocol_name(proto_number):
    """
    Convert protocol number to readable name
    """
    protocol_map = {
        1: "ICMP",
        6: "TCP",
        17: "UDP"
    }
    return protocol_map.get(proto_number, "OTHER")


def format_timestamp():
    """
    Returns current time in readable format
    """
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def save_to_file(data):
    """
    Save packet details to log file
    """
    with open(log_file, "a", encoding="utf-8") as file:
        file.write(data + "\n")


def print_separator():
    print("=" * 60)


def packet_callback(packet):
    global packet_count

    if packet.haslayer(IP):
        packet_count += 1
        ip_layer = packet[IP]

        timestamp = format_timestamp()
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        protocol_number = ip_layer.proto
        protocol_name = get_protocol_name(protocol_number)

        print_separator()
        print(f"Packet Number   : {packet_count}")
        print(f"Timestamp       : {timestamp}")
        print(f"Source IP       : {src_ip}")
        print(f"Destination IP  : {dst_ip}")
        print(f"Protocol Number : {protocol_number}")
        print(f"Protocol Name   : {protocol_name}")

        log_data = (
            f"[{timestamp}] "
            f"Packet #{packet_count} | "
            f"{src_ip} -> {dst_ip} | "
            f"{protocol_name}"
        )

        # TCP Details
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            print(f"Source Port     : {tcp_layer.sport}")
            print(f"Destination Port: {tcp_layer.dport}")
            log_data += f" | TCP {tcp_layer.sport}->{tcp_layer.dport}"

        # UDP Details
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            print(f"Source Port     : {udp_layer.sport}")
            print(f"Destination Port: {udp_layer.dport}")
            log_data += f" | UDP {udp_layer.sport}->{udp_layer.dport}"

        # ICMP Details
        elif packet.haslayer(ICMP):
            icmp_layer = packet[ICMP]
            print(f"ICMP Type       : {icmp_layer.type}")
            log_data += f" | ICMP Type {icmp_layer.type}"

        # Payload
        if packet.haslayer("Raw"):
            try:
                payload = packet["Raw"].load.decode(errors="ignore")
                print(f"Payload         : {payload[:50]}")
                log_data += f" | Payload: {payload[:30]}"
            except:
                pass

        save_to_file(log_data)



def start_sniffing():
    print_separator()
    print("        Advanced Network Sniffer Started")
    print_separator()
    print("Press CTRL+C to stop...")
    print_separator()

    sniff(prn=packet_callback, store=False)


if __name__ == "__main__":
    try:
        start_sniffing()
    except KeyboardInterrupt:
        print_separator()
        print("Sniffing Stopped by User")
        print(f"Total Packets Captured: {packet_count}")
        print(f"Log saved to: {log_file}")
        print_separator()