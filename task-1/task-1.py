"""BLE GATT log"""

from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE, BTLE_ADV_IND, BTLE_CONNECT_REQ
from scapy.layers.bluetooth import ATT_Hdr

def get_AdvA(pcap) -> str:
    """Find the advertising MAC address (AdvA) of the ENV-MeetingRoom BLE device from 
    advertising packets in the capture."""
    
    for pkt in pcap:
        if (
            pkt.haslayer(BTLE) 
            and pkt.haslayer(BTLE_ADV_IND)
            and pkt[BTLE].access_addr == 0x8E89BED6
            and b"ENV-MeetingRoom" in bytes(pkt[BTLE_ADV_IND])
        ):
            return pkt[BTLE_ADV_IND].AdvA
        
        
def get_AA(
    adv_a: str, pcap
    ) -> int:
    """Find the 32-bit connection Access Address (AA) assigned when connecting to the target AdvA."""
    
    for pkt in pcap:
        if (
            pkt.haslayer(BTLE)
            and pkt.haslayer(BTLE_CONNECT_REQ)
            and pkt[BTLE].access_addr == 0x8E89BED6
            and pkt[BTLE_CONNECT_REQ].AdvA == adv_a
            ):
                return pkt[BTLE_CONNECT_REQ].AA
        
        
def get_handle(
    aa: int, pcap
    ) -> int:
    """Locate the GATT characteristic value handle matching the target 128-bit Log Data UUID 
    from 21-byte ATT Read By Type Response entries."""
    
    target_uuid = bytes.fromhex("6e400001b5a3f393e0a9e50e24dc4179")

    for pkt in pcap:
        if (
            pkt.haslayer(BTLE)
            and pkt.haslayer(ATT_Hdr)
            and pkt[BTLE].access_addr == aa
            and pkt[ATT_Hdr].opcode == 0x09
        ):
            payload = bytes(pkt[ATT_Hdr].payload)

            # Byte 0 is the entry size; 21 bytes means a 128-bit UUID declaration
            if payload[0] != 21:
                continue

            for i in range(1, len(payload), 21):
                chunk = payload[i : i + 21]
                uuid_be = chunk[5:21][::-1]

                if uuid_be == target_uuid:
                    return int.from_bytes(chunk[3:5], "little")
                

def get_log(
    aa: int, hdl: int, pcap
    ) -> str:
    """Collect, deduplicate by little-endian sequence number, order, and UTF-8 decode Log Data 
    notification chunks into the full log."""
    
    chunks = {}
    
    for pkt in pcap:
        if(
            pkt.haslayer(BTLE)
            and pkt.haslayer(ATT_Hdr)
            and pkt[BTLE].access_addr == aa
            and pkt[ATT_Hdr].opcode == 0x1b
        ):
            payload = bytes(pkt[ATT_Hdr].payload)
            handle = int.from_bytes(payload[:2], "little")
            
            if handle != hdl:
                continue
            
            seq = int.from_bytes(payload[2:4], "little")
            text = payload[4:]
            
            # Overwrites duplicates
            chunks[seq] = text
            
    log_bytes = []
    for seqn in sorted(chunks):
        log_bytes.append(chunks[seqn])
            
    if (
        max(chunks.keys()) - min(chunks.keys()) + 1 != len(chunks)
    ):
        raise ValueError("Some fragment was missed in the connection.")
    

    log = b"".join(log_bytes).decode("utf-8")
    return log
            
                
def main():             
    pcap = rdpcap("capture-4.pcap")
    target_adv_a = get_AdvA(pcap)
    print(target_adv_a)

    target_aa = get_AA(target_adv_a, pcap)
    print(hex(target_aa))

    target_handle = get_handle(target_aa, pcap)
    print(hex(target_handle))

    log_with_flag = get_log(target_aa, target_handle, pcap)
    print(log_with_flag)

if __name__ == "__main__":
    main()