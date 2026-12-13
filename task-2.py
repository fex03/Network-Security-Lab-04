import zlib
from collections import defaultdict
from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE
from scapy.layers.bluetooth import ATT_Hdr


def xor_bytes(b1: bytes, b2: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(b1, b2))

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
        

sessions = []    
    
for acc_addr in group_by_connections:
    print(f"\nConnections with AA {hex(acc_addr)}: {group_by_connections[acc_addr]}\n")
    
    counter = None
    challenge = None
    cmd_frame = None
    status_frame = None
    cmd_handle = None
    
    for idx in group_by_connections[acc_addr]:
        pkt = pcap[idx]
        
        opcode = pkt[ATT_Hdr].opcode
        payload = bytes(pkt[ATT_Hdr].payload)
        
        if(
            opcode == 0x0b
        ):
            counter = int.from_bytes(payload, "little")
        elif(
            opcode == 0x1b
            and len(payload[2:]) == 4
        ):
            challenge = payload[2:]
        elif(
            (opcode == 0x12
            or opcode == 0x52)
            and len(payload[2:]) == 11
        ):
            cmd_handle = int.from_bytes(payload[:2], "little")
            cmd_frame = payload[2:]
        elif(
            opcode == 0x1b
            and len(payload[2:]) == 11
        ):
            status_frame = payload[2:]
            
    sessions.append((counter, challenge, cmd_frame, status_frame, cmd_handle))
    
print(len(sessions))

opcode_key = bytes(sessions[0][3][0:1])

counter_pt = sessions[0][0].to_bytes(2, "little")
counter_key = xor_bytes(counter_pt, sessions[0][2][1:3])

challenge_key = xor_bytes(sessions[0][1], sessions[0][2][3:7])

plain_opcode = xor_bytes(sessions[0][2][0:1], opcode_key)
plain_counter = sessions[0][0].to_bytes(2, "little")
plain_challenge = sessions[0][1]

plain_7_bytes = plain_opcode + plain_counter + plain_challenge

crc_val = zlib.crc32(plain_7_bytes) & 0xffffffff
crc_bytes = crc_val.to_bytes(4, "little")

crc_key = xor_bytes(sessions[0][2][7:11], crc_bytes)

key = opcode_key + counter_key + challenge_key + crc_key
print(key.hex())

# for s in sessions:
#     xor_bytes(s[2], key)
#     xor_bytes(s[3], key)