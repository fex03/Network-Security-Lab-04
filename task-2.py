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

def get_key_challenge_field(sessions):
    
    for pos in range(8):
        challenge_xor_cmdframe = set()
        
        for s in sessions:
            xor_little_endian = xor_bytes(s[2][pos : pos+4], s[1][::-1])
            challenge_xor_cmdframe.add(xor_little_endian)
            
        if len(challenge_xor_cmdframe) == 1:
            return (pos, "reversed", challenge_xor_cmdframe)
        
        challenge_xor_cmdframe = set()
        for s in sessions:
                    xor_raw = xor_bytes(s[2][pos : pos+4], s[1])
                    challenge_xor_cmdframe.add(xor_raw)
                    
        if len(challenge_xor_cmdframe) == 1:
            return (pos, "raw", challenge_xor_cmdframe)

pos, order, key_challenge_field = get_key_challenge_field(sessions)
print(pos, order, key_challenge_field)

def get_key_opcode_field(sessions):
    for pos in range(3):
        status_frame = set()
        
        for s in sessions:
            status_frame.add(s[3][pos])
            
        if len(status_frame) == 1:
                    return (pos, status_frame)
                
pos, key_opcode_field = get_key_opcode_field(sessions)
print(pos, key_opcode_field)