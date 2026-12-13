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
    
    for idx in group_by_connections[acc_addr]:
        pkt = pcap[idx]
        
        opcode = pkt[ATT_Hdr].opcode
        payload = bytes(pkt[ATT_Hdr].payload)
        
        if(
            opcode == 0x0b
        ):
            print(f"{idx}: {hex(opcode), int.from_bytes(payload, "little")}")
            
        elif(
            opcode == 0x1b
            or opcode == 0x12
            or opcode == 0x52
            ):
            print(f"{idx}: {hex(opcode), 
                    hex(int.from_bytes(payload[:2], "little")), len(payload[2:]), 
                    payload[2:].hex()}")