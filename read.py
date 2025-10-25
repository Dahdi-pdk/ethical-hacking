from scapy.all import rdpcap
pkts = rdpcap("capture_20251025_173658.pcap")
dst_count = {}
for p in pkts:
    if p.haslayer("IP"):
        dst = p["IP"].dst
        dst_count[dst] = dst_count.get(dst, 0) + 1
# tampilkan 10 teratas
top10 = sorted(dst_count.items(), key=lambda x: x[1], reverse=True)[:10]
print(top10)
