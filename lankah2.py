# lankah2_fix.py
from scapy.arch.windows import get_windows_if_list

print("=== Daftar Interface di Windows ===\n")
for i, iface in enumerate(get_windows_if_list()):
    print(f"[{i}] {iface['name']}")
    print(f"    Deskripsi : {iface['description']}")
    print(f"    MAC       : {iface['mac']}")
    print(f"    IPs       : {iface['ips']}")
    print()
