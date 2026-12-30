
from scapy.all import sniff, IP, TCP, UDP, ICMP
import csv
from datetime import datetime

filename = "packets.csv"

# Create CSV file
with open(filename, "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow([
        "Time",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Packet Size",
        "Payload Preview"
    ])

def analyze_packet(packet):

    if IP in packet:

        source = packet[IP].src
        destination = packet[IP].dst
        size = len(packet)

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet:
            protocol = "ICMP"
        else:
            protocol = "Other"

        # Show limited payload metadata, not contents
        payload = str(len(bytes(packet[IP].payload))) + " bytes"

        current_time = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        print("-" * 50)
        print("Time:", current_time)
        print("Source IP:", source)
        print("Destination IP:", destination)
        print("Protocol:", protocol)
        print("Packet Size:", size)
        print("Payload:", payload)

        with open(filename, "a", newline="") as file:
            writer = csv.writer(file)
            writer.writerow([
                current_time,
                source,
                destination,
                protocol,
                size,
                payload
            ])

print("Starting packet sniffer...")
print("Press CTRL+C to stop.")

try:
    sniff(
        filter="ip",
        prn=analyze_packet,
        store=False
    )

except KeyboardInterrupt:
    print("\nPacket capture stopped.")
    print("Results saved to", filename)
