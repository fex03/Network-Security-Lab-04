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

opcode_key = sessions[0][3][0:1]

counter_pt = sessions[0][0].to_bytes(2, "little")
counter_key = xor_bytes(counter_pt, sessions[0][2][1:3])

challenge_key = xor_bytes(sessions[0][1], sessions[0][2][3:7])

plain_opcode = xor_bytes(sessions[0][2][0:1], opcode_key)
plain_7_bytes = plain_opcode + counter_pt + sessions[0][1]
crc_val = zlib.crc32(plain_7_bytes) & 0xFFFFFFFF

key = None
verified_crc_endian = None

for crc_endian in ("little", "big"):
    crc_bytes = crc_val.to_bytes(4, crc_endian)
    crc_key = xor_bytes(sessions[0][2][7:11], crc_bytes)
    candidate_key = opcode_key + counter_key + challenge_key + crc_key

    all_valid = True
    for counter, challenge, cmd_frame, status_frame, cmd_handle in sessions:
        dec_cmd = xor_bytes(cmd_frame, candidate_key)
        expected_crc = (zlib.crc32(dec_cmd[:7]) & 0xFFFFFFFF).to_bytes(4, crc_endian)
        if dec_cmd[7:11] != expected_crc:
            all_valid = False
            break

    if all_valid:
        key = candidate_key
        verified_crc_endian = crc_endian
        break

assert key is not None, "Failed to recover a valid 11-byte key"

print(f"Key (hex): {key.hex()}")
print(f"Command handle: {hex(sessions[0][4])}")
print(f"CRC endianness: {verified_crc_endian}")
print(f"Start counter: {max(s[0] for s in sessions) + 2}\n")

for idx, (counter, challenge, cmd_frame, status_frame, cmd_handle) in enumerate(sessions, start=1):
    dec_cmd = xor_bytes(cmd_frame, key)
    dec_status = xor_bytes(status_frame, key)

    cmd_op = dec_cmd[0]
    cmd_cnt = int.from_bytes(dec_cmd[1:3], "little")
    status_code = dec_status[0]
    status_crc_ok = dec_status[7:11] == (zlib.crc32(dec_status[:7]) & 0xFFFFFFFF).to_bytes(4, verified_crc_endian)

    print(
        f"Session {idx}: cmd_opcode={hex(cmd_op)} | counter={cmd_cnt} | "
        f"status={hex(status_code)} | status_crc_ok={status_crc_ok}"
    )