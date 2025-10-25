#!/usr/bin/env python3
"""
sniffing_rewrite.py

- Coba sniff layer-2 (Ethernet) — butuh Npcap/WinPcap di Windows.
- Jika gagal -> fallback ke layer-3 (IP-only) menggunakan L3RawSocket.
- Menampilkan daftar interface, memungkinkan memilih interface.
- Opsi menyimpan hasil ke file .pcap.
- Dilengkapi handling KeyboardInterrupt dan pesan yang ramah untuk pemula.
"""

import sys
import datetime

# Scapy imports (import L3RawSocket dari modul yang benar)
try:
    from scapy.all import sniff, conf, get_if_list, wrpcap
except Exception as e:
    print("Gagal import scapy.all:", e)
    sys.exit(1)

try:
    from scapy.supersocket import L3RawSocket
except Exception as e:
    # Jika tidak tersedia, beritahu tapi lanjutkan (kita akan coba tanpa L3RawSocket)
    L3RawSocket = None
    print("Catatan: L3RawSocket tidak tersedia pada instalasi Scapy ini. Fallback L3 mungkin terbatas.")

# ---- Konfigurasi pengguna ----
DEFAULT_COUNT = 20        # jumlah paket yang ingin ditangkap (0 untuk terus)
DEFAULT_TIMEOUT = 30      # timeout (detik), None untuk tanpa timeout
SAVE_PCAP = True          # simpan hasil ke file .pcap jika True
PCAP_FILENAME = f"capture_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
# ------------------------------

def is_windows_admin():
    """Cek apakah script berjalan sebagai Administrator (Windows)."""
    if sys.platform != "win32":
        return True  # non-windows: anggap ok (permission check berbeda)
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

def list_interfaces():
    """Tampilkan daftar interface yang tersedia dan kembalikan listnya."""
    ifaces = get_if_list()
    print("Daftar interface terdeteksi:")
    for i, iface in enumerate(ifaces):
        print(f"  [{i}] {iface}")
    return ifaces

def choose_interface(ifaces):
    """Minta pengguna memilih interface; kembalikan nama interface terpilih."""
    try:
        choice = input("Masukkan nomor interface (enter untuk default 0): ").strip()
        if choice == "":
            return ifaces[0]
        idx = int(choice)
        if idx < 0 or idx >= len(ifaces):
            raise IndexError
        return ifaces[idx]
    except Exception:
        print("Pilihan tidak valid. Menggunakan interface default:", ifaces[0])
        return ifaces[0]

def packet_callback(pkt):
    """Callback: dipanggil untuk setiap paket (ringkasan)."""
    print(pkt.summary())
    # Untuk melihat detail paket sekali-sekali: gunakan pkt.show()

def sniff_with_fallback(iface=None, count=DEFAULT_COUNT, timeout=DEFAULT_TIMEOUT, store_for_save=False):
    """
    Coba sniff normal (layer-2) — jika gagal, fallback ke layer-3 (IP-only).
    Jika store_for_save True, fungsi akan mengembalikan daftar paket yang tertangkap.
    Jika False, kembalikan None.
    """
    packets = None
    try:
        print(f"\n[Mencoba sniff layer-2 pada interface '{iface}' (butuh Npcap/WinPcap jika Windows)]")
        # Jika ingin menyimpan nanti, set store=True; else store=False agar hemat memori
        store_flag = bool(store_for_save)
        packets = sniff(iface=iface, prn=packet_callback, count=count,
                        timeout=timeout, store=store_flag)
        print("[Selesai sniff layer-2]")
    except RuntimeError as e:
        # Contoh pesan: "Sniffing and sending packets is not available at layer 2: winpcap is not installed."
        print("\n[ERROR] Gagal sniff layer-2:", e)
        print("[Fallback] Beralih ke layer-3 (IP-only).")
        if L3RawSocket is None:
            print("PERINGATAN: L3RawSocket tidak tersedia. Fallback L3 mungkin tidak berfungsi sempurna.")
        else:
            conf.L3socket = L3RawSocket
        try:
            packets = sniff(prn=packet_callback, count=count, timeout=timeout, store=store_flag)
            print("[Selesai sniff layer-3]")
        except Exception as e2:
            print("Gagal melakukan sniffing pada layer-3 juga:", e2)
            packets = None
    except KeyboardInterrupt:
        print("\n[Interupsi] Sniff dihentikan oleh pengguna (Ctrl+C).")
    except Exception as e:
        print("Terjadi error saat sniffing:", e)

    return packets

def save_packets_if_any(packets, filename=PCAP_FILENAME):
    """Simpan list paket ke file pcap jika ada paket."""
    if not packets:
        print("Tidak ada paket untuk disimpan.")
        return
    try:
        wrpcap(filename, packets)
        print("Sukses menyimpan paket ke:", filename)
    except Exception as e:
        print("Gagal menyimpan pcap:", e)

def main():
    print("=== Simple Scapy Sniffer (Windows-friendly) ===")
    if sys.platform == "win32":
        if not is_windows_admin():
            print("\nPERINGATAN: Disarankan menjalankan script ini sebagai Administrator agar sniff layer-2 dapat berfungsi.")
    print("")

    ifaces = list_interfaces()
    if not ifaces:
        print("Tidak ada interface terdeteksi. Pastikan adaptor jaringan aktif.")
        sys.exit(1)

    iface = choose_interface(ifaces)

    print("\n-- Petunjuk singkat --")
    print("1) Jika ingin sniff layer-2 (lihat MAC/ARP), pastikan Npcap terpasang dan kamu menjalankan script sebagai Administrator.")
    print("2) Jika Npcap tidak ada, script akan otomatis fallback ke layer-3 (hanya IP).")
    print("3) Stop manual: Ctrl+C\n")

    # Jika ingin menyimpan ke pcap, kita perlu menangkap dengan store=True
    store_for_save = bool(SAVE_PCAP)
    packets = sniff_with_fallback(iface=iface, count=DEFAULT_COUNT, timeout=DEFAULT_TIMEOUT, store_for_save=store_for_save)

    # Simpan ke file pcap bila diizinkan dan ada paket
    if SAVE_PCAP:
        save_packets_if_any(packets, PCAP_FILENAME)

    print("\nSelesai. Terima kasih — jangan lupa praktik secara etis dan hanya pada jaringan yang kamu miliki atau punya izin.")

if __name__ == "__main__":
    main()
