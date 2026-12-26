from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

packet_count = 0

def analyze_packet(packet):
    global packet_count
    packet_count += 1

    print("\n" + "=" * 55)
    print("        NETWORK PACKET ANALYZER")
    print("=" * 55)

    print("Packet Number:", packet_count)
    print("Time:", datetime.now().strftime("%H:%M:%S"))

    # Check whether packet contains IPv4
    if IP in packet:
        ip_layer = packet[IP]

        print("Source IP:", ip_layer.src)
        print("Destination IP:", ip_layer.dst)

        # Identify protocol
        if TCP in packet:
            protocol = "TCP"
            print("Source Port:", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif UDP in packet:
            protocol = "UDP"
            print("Source Port:", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        elif ICMP in packet:
            protocol = "ICMP"

        else:
            protocol = "Other IP"

        print("Protocol:", protocol)

    else:
        print("Non-IPv4 Packet")
        print("Packet Summary:", packet.summary())

    # Display packet size
    print("Packet Size:", len(packet), "bytes")

    # Display a limited payload preview
    if Raw in packet:
        payload = bytes(packet[Raw].load[:48])
        print("Payload Preview:", repr(payload))
    else:
        print("Payload: No raw payload available")

    print("=" * 55)


print("===================================")
print("       BASIC NETWORK SNIFFER")
print("===================================")
print("Starting packet capture...")
print("Press CTRL + C to stop capturing.")
print("Capture only authorized network traffic.")

try:
    sniff(prn=analyze_packet, store=False)

except KeyboardInterrupt:
    print("\nPacket capturing stopped.")
    print("Total Packets Captured:", packet_count)