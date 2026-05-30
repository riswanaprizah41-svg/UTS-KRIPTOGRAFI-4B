import hashlib
import os
from datetime import datetime

# ============================================================
# FILE INTEGRITY CHECKER — MD5 & SHA-256
# Mata Kuliah : Keamanan Jaringan / Kriptografi
# Materi      : MD5 dan SHA-256
# Soal        : No. 16 — Ganjil
# ============================================================


def generate_md5(content: str) -> str:
    """Menghasilkan hash MD5 dari string."""
    return hashlib.md5(content.encode('utf-8')).hexdigest()


def generate_sha256(content: str) -> str:
    """Menghasilkan hash SHA-256 dari string."""
    return hashlib.sha256(content.encode('utf-8')).hexdigest()


def generate_md5_file(file_path: str) -> str:
    """Menghasilkan hash MD5 dari file."""
    hash_md5 = hashlib.md5()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_md5.update(chunk)
    return hash_md5.hexdigest()


def generate_sha256_file(file_path: str) -> str:
    """Menghasilkan hash SHA-256 dari file."""
    hash_sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_sha256.update(chunk)
    return hash_sha256.hexdigest()


def compare_files(content1: str, content2: str, label1: str = "File Asli", label2: str = "File Dimodifikasi") -> dict:
    """Membandingkan dua konten file menggunakan MD5 dan SHA-256."""
    md5_1    = generate_md5(content1)
    md5_2    = generate_md5(content2)
    sha256_1 = generate_sha256(content1)
    sha256_2 = generate_sha256(content2)

    return {
        "label1"       : label1,
        "label2"       : label2,
        "md5_1"        : md5_1,
        "md5_2"        : md5_2,
        "sha256_1"     : sha256_1,
        "sha256_2"     : sha256_2,
        "size1"        : len(content1.encode('utf-8')),
        "size2"        : len(content2.encode('utf-8')),
        "md5_match"    : md5_1 == md5_2,
        "sha256_match" : sha256_1 == sha256_2,
        "file_modified": sha256_1 != sha256_2,
    }


def print_separator(char="=", length=65):
    print(char * length)


def print_hash_result(label: str, content: str):
    """Mencetak hasil hash MD5 dan SHA-256 dari sebuah konten."""
    print_separator()
    print(f"  HASH GENERATOR — {label.upper()}")
    print_separator()
    print(f"  Input    : {repr(content[:50])}{'...' if len(content) > 50 else ''}")
    print(f"  Ukuran   : {len(content.encode('utf-8'))} bytes")
    print(f"  MD5      : {generate_md5(content)}")
    print(f"  SHA-256  : {generate_sha256(content)}")
    print_separator()
    print()


def print_comparison(result: dict):
    """Mencetak hasil perbandingan dua file."""
    print_separator()
    print("  HASIL PERBANDINGAN FILE")
    print_separator()

    print(f"\n  [{result['label1'].upper()}]")
    print(f"    Ukuran   : {result['size1']} bytes")
    print(f"    MD5      : {result['md5_1']}")
    print(f"    SHA-256  : {result['sha256_1']}")

    print(f"\n  [{result['label2'].upper()}]")
    print(f"    Ukuran   : {result['size2']} bytes")
    print(f"    MD5      : {result['md5_2']}")
    print(f"    SHA-256  : {result['sha256_2']}")

    print()
    print_separator("-")
    print("  ANALISIS PERBANDINGAN")
    print_separator("-")

    md5_status    = "SAMA    ✓" if result["md5_match"]    else "BERBEDA ✗"
    sha256_status = "SAMA    ✓" if result["sha256_match"] else "BERBEDA ✗"
    integ_status  = "FILE TIDAK DIMODIFIKASI ✓" if not result["file_modified"] else "PERUBAHAN TERDETEKSI ✗"

    print(f"  MD5 Match    : {md5_status}")
    print(f"  SHA256 Match : {sha256_status}")
    print(f"  Status       : {integ_status}")

    if result["file_modified"]:
        selisih = abs(result["size1"] - result["size2"])
        print(f"  Selisih Byte : {selisih} bytes")

    print_separator()
    print()


def print_analysis():
    """Mencetak analisis MD5 vs SHA-256."""
    print_separator()
    print("  ANALISIS: MD5 vs SHA-256")
    print_separator()

    print("""
  [MENGAPA MD5 TIDAK LAGI DIREKOMENDASIKAN]

  1. Collision Attack
     - Dua file berbeda dapat menghasilkan hash yang sama
     - Dibuktikan oleh Wang & Yu pada tahun 2004
     - Penyerang dapat membuat file palsu dengan hash identik

  2. Length Extension Attack
     - Penyerang dapat menambahkan data ke pesan
       tanpa mengetahui isi aslinya
     - Hash yang dihasilkan tetap valid

  3. Rainbow Table Attack
     - Hash MD5 hanya 128-bit (ruang kecil)
     - Database precomputed hash tersedia untuk
       miliaran kata sandi umum

  4. Kecepatan = Kelemahan
     - GPU modern dapat mencoba miliards hash MD5/detik
     - Membuat brute force lebih mudah dilakukan

  [KEUNGGULAN SHA-256]

  1. Output 256-bit (64 karakter hex)
     - Ruang hash jauh lebih besar dari MD5 (128-bit)
     - Collision tidak mungkin secara komputasi

  2. Collision Resistance
     - Belum ada collision attack praktis hingga saat ini
     - Direkomendasikan oleh NIST (FIPS 180-4)

  3. Avalanche Effect
     - Perubahan 1 bit input → ~50% bit output berubah
     - Hash tidak dapat diprediksi dari perubahan kecil

  4. Standar Industri
     - Digunakan oleh: SSL/TLS, Bitcoin, GPG, Git
     - Telah diaudit publik lebih dari 20 tahun
""")

    print("  TABEL PERBANDINGAN")
    print_separator("-")
    print(f"  {'Parameter':<22} {'MD5':<25} {'SHA-256'}")
    print_separator("-")
    rows = [
        ("Panjang output",    "128-bit (32 hex)",         "256-bit (64 hex)"),
        ("Collision resist.", "Rentan (broken)",           "Aman"),
        ("Rekomendasi NIST",  "Tidak direkomendasikan",   "Direkomendasikan"),
        ("Kecepatan hashing", "~500 MB/s",                "~200 MB/s"),
        ("Penggunaan kini",   "Checksum non-kritis",      "SSL/TLS, Bitcoin, GPG"),
    ]
    for r in rows:
        print(f"  {r[0]:<22} {r[1]:<25} {r[2]}")
    print_separator()
    print()


# ============================================================
# MAIN — SIMULASI PENGUJIAN
# ============================================================

if __name__ == "__main__":

    print()
    print_separator()
    print("  FILE INTEGRITY CHECKER — UTS Soal No. 16 (Ganjil)")
    print(f"  Dijalankan: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print_separator()
    print()

    # ----------------------------------------------------------
    # BAGIAN 1: Hash Generator
    # ----------------------------------------------------------
    print(">>> BAGIAN 1: HASH GENERATOR\n")

    contoh_teks = "Halo, ini adalah pesan rahasia!"
    print_hash_result("Contoh Teks", contoh_teks)

    # ----------------------------------------------------------
    # BAGIAN 2: Simulasi File Asli vs File Dimodifikasi
    # ----------------------------------------------------------
    print(">>> BAGIAN 2: SIMULASI PERBANDINGAN FILE\n")

    file_asli = (
        "Ini adalah konten file asli untuk pengujian integritas.\n"
        "Nama file: dokumen_penting.txt\n"
        "Tanggal  : 2025-01-01\n"
        "Penulis  : Mahasiswa A\n"
    )

    file_modifikasi = (
        "Ini adalah konten file asli untuk pengujian integritas.\n"
        "Nama file: dokumen_penting.txt\n"
        "Tanggal  : 2025-01-15\n"   # <-- diubah
        "Penulis  : Mahasiswa A\n"
    )

    hasil = compare_files(file_asli, file_modifikasi)
    print_comparison(hasil)

    # Simulasi file identik (tidak dimodifikasi)
    hasil_sama = compare_files(file_asli, file_asli, "File Asli", "Salinan File (Identik)")
    print_comparison(hasil_sama)

    # ----------------------------------------------------------
    # BAGIAN 3: Analisis MD5 vs SHA-256
    # ----------------------------------------------------------
    print(">>> BAGIAN 3: ANALISIS\n")
    print_analysis()

    print("  Selesai.")
    print_separator()
    print()
