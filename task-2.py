from collections import defaultdict
from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE
from scapy.layers.bluetooth import ATT_Hdr

pcap = rdpcap("capture-5.pcap")

group_by_connections = defaultdict(list)

for idx, pkt in enumerate(pcap):
    if not pkt.haslayer(BTLE):
        continue
    
    acc_addr = pkt[BTLE].access_addr
    
    if acc_addr != 0x8e89bed6 and pkt.haslayer(ATT_Hdr):
        group_by_connections[acc_addr].append(idx)
            
for acc_addr in group_by_connections:
        print(f"\nConnections with AA {hex(acc_addr)}: {group_by_connections[acc_addr]}\n")