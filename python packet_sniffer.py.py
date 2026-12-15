from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def analyze_packet(packet):
    # Ensure the packet contains an IPv4 layer (Layer 3)
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # Identify Transport Layer protocol (Layer 4)
        protocol = "Other"
        sport, dport = None, None

        if TCP in packet:
            protocol = "TCP"
            sport = packet[TCP].sport
            dport = packet[TCP].dport
        elif UDP in packet:
            protocol = "UDP"
            sport = packet[UDP].sport
            dport = packet[UDP].dport
        elif ICMP in packet:
            protocol = "ICMP"

        # Display routing and protocol details
        print("-" * 60)
        if sport and dport:
            print(f"[{protocol}] {src_ip}:{sport}  --->  {dst_ip}:{dport}")
        else:
            print(f"[{protocol}] {src_ip}  --->  {dst_ip}")

        # Extract Application Layer payload (Layer 7)
        if Raw in packet:
            raw_bytes = packet[Raw].load
            # Replace unreadable binary/encrypted bytes with ''
            readable_text = raw_bytes.decode("utf-8", errors="replace")
            print(f"Payload ({len(raw_bytes)} bytes): {readable_text[:120]}")

def start_capture(packet_limit=15):
    print(f"Capturing {packet_limit} packets... (Press Ctrl+C to stop)\n")
    # store=False keeps memory usage low during live capture
    sniff(prn=analyze_packet, count=packet_limit, store=False)

if __name__ == "__main__":
    start_capture(packet_limit=15)
