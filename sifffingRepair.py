# sniffing.py
"""
Sniffing sederhana dengan Scapy (Windows-friendly)
- Mencoba layer-2 (butuh Npcap/WinPcap)
- Jika gagal -> fallback ke layer-3 (IP only)
- Bisa memilih interface, menyimpan ke file pcap
"""

from scapy.all import sniff, conf, L3RawSocket, get_if_list, wrpcap
import sys
import datetime

# ---- Konfigurasi pengguna (ubah sesuai kebutuhan) ----
DEFAULT_COUNT = 20        # jumlah paket yang ingin ditangkap (set 0 untuk terus)
DEFAULT_TIMEOUT = 30      # timeout detik (None = tidak pakai timeout)
SAVE_PCAP = True          # apakah ingin menyimpan hasil ke file .pcap
PCAP_FILENAME = f"capture_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
# ----------------------------------------------------

def list_interfaces():
    """Tampilkan daftar interface yang tersedia."""
    ifaces = get_if_list()
    print("Daftar interface yang terdeteksi:")
    for i, iface in enumerate(ifaces):
        print(f"  [{i}] {iface}")
    return ifaces

def choose_interface(ifaces):
    """Minta pengguna memilih interface (fallback: interface pertama)."""
    try:
        choice = input("Masukkan nomor interface (enter untuk default 0): ").strip()
        if choice == "":
            return ifaces[0]
        idx = int(choice)
        return ifaces[idx]
    except Exception as e:
        print("Pilihan tidak valid, memakai interface default:", ifaces[0])
        return ifaces[0]

def packet_callback(pkt):
    """Fungsi yang dipanggil untuk setiap paket yang tertangkap."""
    # Cetak ringkasan singkat
    print(pkt.summary())
    # Jika ingin melihat detail: uncomment baris berikut (akan panjang)
    # pkt.show()

def do_sniff(iface, count=DEFAULT_COUNT, timeout=DEFAULT_TIMEOUT):
    """Coba sniff biasa (layer2). Jika RuntimeError muncul, fallback L3."""
    try:
        print(f"\n[Mencoba sniff layer-2 pada interface '{iface}' ...] (butuh Npcap/WinPcap)")
        sniff(iface=iface, prn=packet_callback, count=count, timeout=timeout, store=False)
        print("[Selesai sniff layer-2]")
    except RuntimeError as e:
        # Error seperti "winpcap is not installed" biasanya akan masuk sini
        print("\n[ERROR] Gagal sniffing layer-2:", e)
        print("[Fallback] Beralih ke layer-3 (IP-only) menggunakan L3RawSocket.")
        conf.L3socket = L3RawSocket
        sniff(prn=packet_callback, count=count, timeout=timeout, store=False)
        print("[Selesai sniff layer-3]")

def save_capture_example(iface, count=100, timeout=10):
    """Contoh: tangkap beberapa paket dan simpan ke file pcap (memori lalu ke disk)."""
    print(f"\n[Mencoba menangkap {count} paket untuk disimpan ke {PCAP_FILENAME} ...]")
    # Tangkap dan simpan ke list
    packets = sniff(iface=iface, count=count, timeout=timeout)
    if packets:
        wrpcap(PCAP_FILENAME, packets)
        print("Sukses menyimpan:", PCAP_FILENAME)
    else:
        print("Tidak ada paket yang tertangkap.")

def main():
    print("=== Simple Scapy Sniffer (Windows-friendly) ===\n")
    ifaces = list_interfaces()
    if not ifaces:
        print("Tidak ada interface terdeteksi. Pastikan adaptor jaringan aktif.")
        sys.exit(1)

    iface = choose_interface(ifaces)

    print("\n-- Tips sebelum menjalankan --")
    print("1) Pastikan kamu menjalankan script sebagai Administrator.")
    print("2) Jika ingin sniff layer-2 (lihat MAC, ARP, dll.), pastikan Npcap telah diinstal.")
    print("3) Untuk menghentikan sniffing manual: Ctrl+C\n")

    # Jalankan sniff (dengan fallback otomatis)
    do_sniff(iface, count=DEFAULT_COUNT, timeout=DEFAULT_TIMEOUT)

    # Opsi: simpan beberapa paket ke file pcap (uncomment jika mau)
    if SAVE_PCAP:
        # contoh: simpan 50 paket (sesuaikan)
        save_capture_example(iface, count=50, timeout=10)

if __name__ == "__main__":
    main()
