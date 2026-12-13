from collections import defaultdict
from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE
from scapy.layers.bluetooth import ATT_Hdr

pcap = rdpcap("capture-5.pcap")

group_by_connections = defaultdict(list)
connections_idx = []

for idx, pkt in enumerate(pcap):
    if not pkt.haslayer(BTLE):
        continue
    
    acc_addr = pkt[BTLE].access_addr
    
    if acc_addr != 0x8e89bed6 and pkt.haslayer(ATT_Hdr):
        group_by_connections[acc_addr].append(idx)
        connections_idx.append(idx)
            
for acc_addr in group_by_connections:
    print(f"\nConnections with AA {hex(acc_addr)}: {group_by_connections[acc_addr]}\n")
    
for idx, pkt in enumerate(pcap):
    if idx in connections_idx:
        if pkt[ATT_Hdr].opcode == 0x0a or pkt[ATT_Hdr].opcode == 0x0b:
            print(f"{idx}: {hex(pkt[ATT_Hdr].opcode), pkt[ATT_Hdr].payload,int.from_bytes(pkt[ATT_Hdr].payload, "little")}")