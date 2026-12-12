from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE_RF, BTLE, BTLE_DATA, BTLE_ADV, BTLE_ADV_IND, BTLE_CONNECT_REQ
from scapy.layers.bluetooth import L2CAP_Hdr, ATT_Hdr

def get_AdvA(pcap):
    
    for pkt in pcap:
        if (pkt.haslayer(BTLE) 
        and pkt.haslayer(BTLE_ADV_IND)
        and pkt[BTLE].access_addr == 0x8E89BED6
        and b"ENV-MeetingRoom" in bytes(pkt[BTLE_ADV_IND])):
            return pkt[BTLE_ADV_IND].AdvA
        
        
def get_AA(adv_a, pcap):
    for pkt in pcap:
        if (pkt.haslayer(BTLE)
            and pkt.haslayer(BTLE_CONNECT_REQ)
            and pkt[BTLE].access_addr == 0x8E89BED6
            and pkt[BTLE_CONNECT_REQ].AdvA == adv_a):
            return pkt[BTLE_CONNECT_REQ].AA
        
        
pcap = rdpcap("capture-4.pcap")
adv_a = get_AdvA(pcap)
print(adv_a)

aa = get_AA(adv_a, pcap)
print(aa)
