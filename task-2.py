from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE
from scapy.layers.bluetooth import ATT_Hdr

pcap = rdpcap("capture-5.pcap")

connections = []

for pkt in pcap:
    if(
        pkt.haslayer(BTLE)
    ):
        if pkt[BTLE].access_addr not in connections:
            connections.append(pkt[BTLE].access_addr)
            
print(connections)
            
for conn in connections:
        print(f"\nConnections with AA: {conn}\n")
        for idx, pkt in enumerate(pcap):
            if(
                pkt.haslayer(BTLE)
            ):
                if pkt[BTLE].access_addr == conn:
                    print(idx)