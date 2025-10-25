from scapy.all import sniff 

#fungsi untuk mendapatkan paket
def packet_callback(packet):
	print(packet.show())

sniff(prn = packet_callback, count = 15)
