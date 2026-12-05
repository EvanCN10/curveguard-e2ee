# Blueprint Proyek Final Project Kriptografi: E2EE Secure Chat & File Transfer dengan Attacker/Server View

Dokumen ini merupakan spesifikasi teknis, arsitektur kriptografi, struktur repositori, dan panduan pengujian untuk Final Project mata kuliah **Kriptografi (S-1 Teknologi Informasi ITS)**.

---

## 1. Rekomendasi Nama Proyek & Repositori GitHub

Pilih nama repositori yang langsung mencerminkan algoritma inti (**ECC**), mekanisme keamanan (**E2EE / Zero-Knowledge**), dan fitur pembedanya (**Interceptor / Relay**).

| Pilihan Nama Repo GitHub | Nama Aplikasi | Fokus Kesan Teknis |
| :--- | :--- | :--- |
| **`curveguard-e2ee`** *(Rekomendasi Utama)* | **CurveGuard** | Jelas menonjolkan Elliptic Curve (`Curve`), keamanan aktif (`Guard`), dan protokol `E2EE`. Singkat dan profesional untuk portofolio. |
| **`ec-vault-relay`** | **ECVault Relay** | Menekankan kombinasi Elliptic Curve (`EC`) dan arsitektur *Zero-Knowledge Relay Server*. |
| **`p256-e2ee-lab`** | **P256-Lab** | Sangat akademis; langsung menyebut standar kurva industri `NIST P-256` yang diimplementasikan. |
| **`ecc-zero-trust-chat`** | **ZeroTrust ECC** | Mudah langsung dipahami dosen hanya dari membaca tautan GitHub. |

**Format deskripsi GitHub (*About*):**
> *End-to-End Encrypted (E2EE) Chat & File Transfer platform powered by Elliptic Curve Cryptography (ECDH + ECDSA on NIST P-256 & AES-256-GCM), featuring a real-time Zero-Knowledge Relay/Attacker Interceptor View and ECC vs. RSA Performance Benchmark Lab. Built with Python (FastAPI) and Next.js 16.*

---

## 2. Arsitektur Sistem: Mempertahankan Prinsip E2EE dengan Backend Python

Dalam standar kriptografi E2EE sejati, *relay server* tidak boleh mengetahui kunci privat maupun isi *plaintext* milik pengguna. Karena seluruh logika kriptografi akan ditulis dalam **Python** sementara antarmuka dibangun dengan **Next.js 16**, arsitektur backend **wajib dipisah secara logis menjadi dua zona terisolasi** agar tidak melanggar prinsip kriptografi (*Rubrik Ketepatan ECC — 25%*):

1. **Zona 1 — Isolated Client Crypto Engines (`backend/client_nodes/`):**
   Mensimulasikan proses kriptografi lokal di perangkat **Client A (Alice)** dan **Client B (Bob)** sebagai dua *instance* independen di Python.
   * Masing-masing *node* menyimpan *Identity Private Key* dan *Ephemeral Private Key* di ruang memorinya sendiri.
   * Seluruh operasi `KeyGen`, `ECDSA Sign/Verify`, `ECDH Derive`, `HKDF`, dan `AES-256-GCM Encrypt/Decrypt` dieksekusi di zona ini.
2. **Zona 2 — Untrusted Relay Server & Attacker Interceptor (`backend/relay_server/`):**
   Berperan sebagai jaringan publik dan server perantara yang **tidak dipercaya (*untrusted*)**.
   * **Zero-Knowledge Boundary:** Modul ini secara struktural **tidak memiliki akses** ke objek `ClientNode` maupun kunci privat. Ia hanya menerima dan meneruskan paket data (*wire payload*) berisi *Public Key*, *ECDSA Signature*, *Nonce/IV*, dan *Ciphertext* dalam format Base64/Hex.
   * Dilengkapi modul **Attacker Simulator** untuk menginjeksi serangan nyata di tengah jalur transmisi (*Man-in-the-Middle*, *Bit-Flipping Tampering*, dan *Replay Attack*).
3. **Zona 3 — Interactive Frontend (`frontend/` — Next.js 16):**
   Menyajikan tata letak **3 kolom (*Split-Screen*)** secara *real-time*:
   * **Kolom Kiri:** Antarmuka Client A (Alice).
   * **Kolom Tengah:** Panel *Untrusted Relay / Attacker View* (menampilkan log paket mentah yang lewat di jaringan + tombol simulasi serangan).
   * **Kolom Kanan:** Antarmuka Client B (Bob).

*(Catatan untuk Laporan & Video: Jelaskan secara eksplisit bahwa pemisahan `ClientNode` dan `RelayServer` di Python dibuat untuk mensimulasikan dua perangkat klien independen dan satu server perantara tanpa perlu membuka dua mesin fisik terpisah, dengan jaminan batas isolasi data yang ketat).*

---

## 3. Spesifikasi Matematis & Skema Kriptografi (Rubrik 25%)

Proyek ini menggabungkan dua skema ECC utama (**ECDH** dan **ECDSA**) dengan enkripsi terautentikasi (**AES-256-GCM**) menggunakan standar kurva **NIST P-256 (`secp256r1`)**.

### 3.1. Parameter Kurva Eliptik (`NIST P-256 / secp256r1`)
Kurva didefinisikan pada *prime finite field* $\mathbb{F}_p$ dengan persamaan Weierstrass:
$$y^2 \equiv x^3 + ax + b \pmod p$$
* Ukuran kunci: $256\text{-bit}$ (setara tingkat keamanan $128\text{-bit}$ simetris dan setara dengan **RSA $3072\text{-bit}$**).
* Titik generator dasar: $G = (x_G, y_G)$ dengan orde prima $n$.
* Keamanan berbasis **ECDLP (*Elliptic Curve Discrete Logarithm Problem*)**: menghitung kunci publik $Q = d \cdot G$ dari kunci privat $d$ dan titik $G$ sangat cepat, tetapi mencari $d$ dari $(Q, G)$ secara komputasi tidak layak.

### 3.2. Protokol *Authenticated Key Exchange* (ECDH + ECDSA)
Mengapa tidak cukup hanya ECDH? Karena ECDH murni rentan terhadap serangan **Man-in-the-Middle (MITM)**. Penambahan **ECDSA** mengatasi celah tersebut sekaligus mendukung *Forward Secrecy* lewat kunci *ephemeral* (sekali pakai per sesi).

1. **Identity Key Generation (Jangka Panjang):**
   * Alice membangkitkan pasangan kunci identitas ECDSA: $(d_{A,\text{id}}, Q_{A,\text{id}})$ di mana $Q_{A,\text{id}} = d_{A,\text{id}} \cdot G$.
   * Bob membangkitkan pasangan kunci identitas ECDSA: $(d_{B,\text{id}}, Q_{B,\text{id}})$ di mana $Q_{B,\text{id}} = d_{B,\text{id}} \cdot G$.
2. **Ephemeral Key Generation & Signing (Per Sesi):**
   * Alice membangkitkan kunci sementara ECDH $(d_{A,\text{eph}}, Q_{A,\text{eph}})$ lalu menandatangani kunci publik sementaranya menggunakan kunci identitasnya:
     $$\sigma_A = \text{ECDSA\_Sign}\left(d_{A,\text{id}},\; \text{SHA-256}(Q_{A,\text{eph}})\right)$$
   * Bob melakukan hal serupa untuk menghasilkan $(Q_{B,\text{eph}}, \sigma_B)$.
3. **Verifikasi Identitas di Kedua Sisi (Anti-MITM):**
   * Saat menerima $(Q_{A,\text{eph}}, \sigma_A)$ melalui Relay Server, Bob menjalankan:
     $$\text{ECDSA\_Verify}\left(Q_{A,\text{id}},\; \text{SHA-256}(Q_{A,\text{eph}}),\; \sigma_A\right) \in \{\text{VALID}, \text{INVALID}\}$$
   * Jika hasil `INVALID`, sesi langsung dibatalkan (*Handshake Aborted*).
4. **Perhitungan Shared Secret (ECDH):**
   * Alice menghitung titik bersama: $S_A = d_{A,\text{eph}} \cdot Q_{B,\text{eph}} = d_{A,\text{eph}} \cdot d_{B,\text{eph}} \cdot G$.
   * Bob menghitung titik bersama: $S_B = d_{B,\text{eph}} \cdot Q_{A,\text{eph}} = d_{B,\text{eph}} \cdot d_{A,\text{eph}} \cdot G$.
   * Karena sifat komutatif perkalian skalar pada kurva eliptik, $S_A = S_B = S$, dan koordinat $x_S$ digunakan sebagai *raw shared secret*.
5. **Key Derivation (HKDF) & Enkripsi Pesan/File (AES-256-GCM):**
   * *Raw shared secret* $x_S$ tidak langsung dipakai sebagai kunci enkripsi, melainkan diproses lewat **HKDF-SHA256** untuk menghasilkan kunci sesi simetris $K_{\text{session}}$ ($256\text{-bit}$):
     $$K_{\text{session}} = \text{HKDF-SHA256}(\text{IKM} = x_S,\; \text{salt},\; \text{info} = \text{"curveguard-v1"})$$
   * Setiap pesan teks atau file (gambar/PDF hingga 5 MB) dienkripsi menggunakan **AES-256-GCM** dengan *nonce* acak $96\text{-bit}$ (12 byte) yang unik per pesan serta *sequence number* pada *Associated Data (AAD)* untuk mencegah *replay attack*:
     $$(C, T_{\text{auth}}) = \text{AES-256-GCM\_Encrypt}(K_{\text{session}},\; \text{nonce},\; P,\; \text{AAD} = \text{seq\_id})$$

---

## 4. Rincian Fitur Aplikasi (Next.js 16 + Python)

### Fitur 1: Split-Screen E2EE Chat & Secure File Transfer
* **Handshake Wizard Interaktif:** Tombol *"Initialize Secure Session (ECDH + ECDSA)"* yang menampilkan progres langkah demi langkah: pembentukan kunci $\rightarrow$ tanda tangan ECDSA $\rightarrow$ pertukaran kunci publik via Relay $\rightarrow$ verifikasi $\rightarrow$ konfirmasi *Shared Secret* identik (ditampilkan lewat 8 karakter *Fingerprint Hash* di sisi Alice dan Bob).
* **Kirim Teks & File Terenkripsi:** Mendukung pengiriman pesan teks dan unggah file (`.txt`, `.pdf`, `.png`, `.jpg`). Di sisi pengirim, file diubah menjadi *bytes* lalu dienkripsi dengan AES-256-GCM; di sisi penerima, file didekripsi dan bisa langsung diunduh kembali utuh (*checksum SHA-256* sebelum & sesudah transfer ditampilkan untuk pembuktian integritas).

### Fitur 2: Panel Tengah — "Untrusted Server & Attacker View" (Nilai Jual Utama)
* **Live Wire Packet Sniffer:** Setiap paket yang melintas ditampilkan secara transparan dalam format JSON (*sender*, *seq_id*, *nonce_hex*, *ciphertext_base64*, *auth_tag_hex*, *ecdsa_signature_hex*). Panel ini membuktikan secara visual bahwa server **tidak pernah melihat isi pesan atau file asli**.
* **Mode Serangan 1 — Simulasi MITM (Man-in-the-Middle):**
  * Penyerang (*Mallory*) mencegat paket *handshake* dan mengganti $Q_{A,\text{eph}}$ dengan kunci publik milik penyerang ($Q_{M,\text{eph}}$).
  * Tersedia *toggle* perbandingan: **"Tanpa ECDSA (Vulnerable)"** (penyerang berhasil menyadap pesan) vs. **"Dengan ECDSA (Protected)"** (Bob langsung mendeteksi tanda tangan tidak cocok dengan $Q_{A,\text{id}}$ dan memblokir koneksi dengan peringatan merah).
* **Mode Serangan 2 — Simulasi Ciphertext Tampering (Bit-Flipping):**
  * Penyerang memodifikasi 1 byte pada *ciphertext* yang sedang lewat di panel tengah sebelum diteruskan ke Bob.
  * Saat Bob mendekripsi, validasi *Authentication Tag* ($T_{\text{auth}}$) AES-256-GCM gagal (`InvalidTag`), pesan ditolak, dan peringatan manipulasi data muncul.
* **Mode Serangan 3 — Simulasi Replay Attack:**
  * Penyerang menekan tombol **"Replay Last Packet"** untuk mengirim ulang paket terenkripsi yang sebelumnya valid.
  * Client penerima menolak paket tersebut karena `seq_id` dan `nonce` sudah tercatat pernah diproses (*Anti-Replay Window*).

### Fitur 3: Quantitative Benchmark Lab (ECC P-256 vs. RSA-2048 & RSA-3072)
* Halaman/tab khusus yang memanggil *endpoint* Python untuk menjalankan $N$ iterasi (misalnya $N = 100$ iterasi secara langsung) dan mengukur:
  1. **Waktu Key Generation** (ms)
  2. **Waktu Signing / Key Agreement** (ms)
  3. **Waktu Verification** (ms)
  4. **Ukuran Kunci Publik & Signature** (bytes)
* Hasil langsung ditampilkan dalam bentuk tabel komparasi dan grafik batang (*bar chart*) agar mudah diambil sebagai data pengujian objektif untuk laporan dan video demo.

### Fitur 4: ECC Parameter & Coordinate Inspector
* Laci (*drawer*) atau modal edukatif yang menampilkan nilai nyata dari sesi berjalan: koordinat $(x, y)$ dalam heksadesimal untuk $Q_{A,\text{eph}}$, $Q_{B,\text{eph}}$, hasil *raw shared secret* $x_S$ (terpotong/tersensor sebagian dengan tombol *reveal* khusus demo), dan *derived key* HKDF.

---

## 5. Tech Stack & Struktur Direktori Proyek

### Tech Stack
* **Frontend:**
  * **Next.js 16** (App Router, Turbopack)
  * **React 19** + **TypeScript**
  * **Tailwind CSS v4**
  * **Lucide React** (ikon) & **Recharts** (grafik benchmark ECC vs RSA)
* **Backend (Crypto Engine & Relay):**
  * **Python 3.11+**
  * **FastAPI** + **Uvicorn** (REST API & WebSocket/SSE untuk *live packet feed*)
  * **`cryptography` (`pyca/cryptography`)** — *library* kriptografi standar industri di Python (`ec.SECP256R1`, `ECDH`, `ECDSA`, `HKDF`, `AESGCM`, `rsa`)
  * **Pydantic v2** (validasi skema paket jaringan)

### Struktur Direktori Monorepo
```text
curveguard-e2ee/
├── README.md
├── backend/
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py                  # Entry point FastAPI + CORS + Router
│   │   ├── models/
│   │   │   └── schemas.py           # Skema Pydantic (HandshakePacket, EncryptedPacket, AttackConfig)
│   │   ├── client_nodes/            # ZONA 1: Isolated Client Crypto Engines
│   │   │   ├── ecc_engine.py        # Implementasi murni ECDH, ECDSA, HKDF, AES-256-GCM (P-256)
│   │   │   └── client_manager.py    # State terisolasi untuk Node Alice & Node Bob (keystores terpisah)
│   │   ├── relay_server/            # ZONA 2: Untrusted Zero-Knowledge Relay & Attacker
│   │   │   ├── relay.py             # Hanya menyimpan & meneruskan ciphertext + log wire packets
│   │   │   └── attacker.py          # Logic simulasi MITM, Bit-Flip Tampering, & Replay Attack
│   │   ├── benchmarks/
│   │   │   └── ecc_vs_rsa.py        # Script pengujian performa P-256 vs RSA-2048 vs RSA-3072
│   │   └── api/
│   │       └── routes.py            # Endpoint REST + WebSocket feed
└── frontend/                        # Next.js 16 (App Router)
    ├── package.json
    ├── next.config.ts
    └── src/
        ├── app/
        │   ├── layout.tsx
        │   ├── page.tsx             # Workspace utama 3-Kolom (Alice | Relay/Attacker | Bob)
        │   └── benchmark/
        │       └── page.tsx         # Halaman Benchmark ECC vs RSA
        ├── components/
        │   ├── ClientPanel.tsx      # Komponen UI Chat & File Transfer (dipakai Alice & Bob)
        │   ├── RelayAttackerPanel.tsx # Panel tengah Wire Sniffer + Kontrol Serangan
        │   ├── HandshakeModal.tsx   # Visualisasi alur ECDH + ECDSA & titik koordinat (x, y)
        │   └── BenchmarkCharts.tsx  # Tabel & Grafik perbandingan ECC vs RSA
        └── lib/
            └── api.ts               # Fetch client & WebSocket listener ke FastAPI
```

---

## 6. Kontrak API Backend (FastAPI)

| Method & Endpoint | Fungsi | Output Utama |
| :--- | :--- | :--- |
| `POST /api/session/init` | Membangkitkan *Identity Keys* & memulai *Handshake* ECDH + ECDSA antara Alice dan Bob. Menerima flag `{ "ecdsa_enabled": true, "mitm_attack": false }`. | Status *handshake* (`ESTABLISHED` / `ABORTED_MITM_DETECTED`), koordinat kunci publik $(x, y)$, *signature* ECDSA, dan *session fingerprint*. |
| `POST /api/messages/send` | Client pengirim mengenkripsi teks/file secara lokal di `client_nodes`, lalu mengirim paket terenkripsi ke `relay_server`. | ID paket, *wire payload* (nonce, ciphertext, auth tag), status dekripsi di penerima (`DECRYPTED_OK` / `REJECTED_TAMPERED`). |
| `POST /api/attacker/config` | Mengaktifkan/mematikan mode serangan di panel tengah (`mitm_active`, `tamper_next_packet`). | Konfirmasi status mode penyerang. |
| `POST /api/attacker/replay/{packet_id}` | Mengirim ulang paket terenkripsi lama ke penerima untuk menguji pertahanan *Anti-Replay*. | Status penolakan (`REJECTED_REPLAY_DETECTED`) beserta alasan teknis `seq_id` duplikat. |
| `GET /api/relay/logs` | Mengambil seluruh riwayat paket mentah (*ciphertext-only*) yang melintas di server. | Array *wire packets* untuk ditampilkan di panel tengah. |
| `POST /api/benchmark/run` | Menjalankan *benchmark* performa ECC `P-256` vs `RSA-2048` vs `RSA-3072` untuk jumlah iterasi tertentu (default: `100`). | JSON berisi rata-rata waktu (ms) dan ukuran byte untuk *KeyGen*, *Sign/ECDH*, dan *Verify*. |

---

## 7. Matriks Pengujian Keamanan & Pemetaan Penilaian

Gunakan tabel skenario berikut untuk bab **Analisis Keamanan & Pengujian** di Laporan (25%) serta skrip **Video Demo Maksimal 5 Menit** (25%):

### 7.1. Skenario Pengujian Fungsional & Keamanan
| Kode Uji | Skenario Pengujian | Ekspektasi Hasil Sistem | Properti Keamanan Teruji |
| :--- | :--- | :--- | :--- |
| **TC-01** | *Handshake* normal dengan ECDSA aktif | Kedua pihak memverifikasi $\sigma_A, \sigma_B$ valid dan menghasilkan *fingerprint* $x_S$ yang identik. | *Key Agreement & Authentication* |
| **TC-02** | Kirim pesan teks & file PDF (1 MB) | Penerima membaca teks asli & mengunduh PDF dengan hash SHA-256 identik; panel server hanya menampilkan *ciphertext* acak. | *Confidentiality (E2EE)* |
| **TC-03** | Simulasi MITM (Tanpa ECDSA vs. Dengan ECDSA) | Tanpa ECDSA: penyerang sukses menyadap pesan. Dengan ECDSA: verifikasi tanda tangan gagal dan sesi diblokir otomatis. | *MITM Resistance* |
| **TC-04** | Simulasi *Bit-Flipping* (ubah 1 byte *ciphertext*) | Dekripsi AES-256-GCM gagal (`InvalidTag`); pesan ditolak di sisi penerima. | *Message Integrity* |
| **TC-05** | Simulasi *Replay Attack* (kirim ulang paket valid) | Paket ditolak karena `seq_id` dan `nonce` sudah terekam digunakan. | *Replay Protection* |
| **TC-06** | *Benchmark* 100 iterasi ECC P-256 vs RSA-3072 | ECC menunjukkan *KeyGen* jauh lebih cepat serta ukuran kunci publik dan *signature* jauh lebih kecil pada tingkat keamanan setara ($128\text{-bit}$). | *Efficiency & Performance* |

### 7.2. Pembagian Waktu Video Demo (Maksimal 5 Menit)
* **00:00 – 00:55 (Konsep & Matematika ECC):** Jelaskan latar belakang masalah E2EE, alasan pemilihan kurva **NIST P-256**, arsitektur pemisahan *Isolated Client Nodes* vs *Zero-Knowledge Relay* di Python, serta alur matematis ECDH ($S = d_A \cdot Q_B$) + ECDSA + HKDF + AES-256-GCM.
* **00:55 – 02:15 (Demo Alur Normal):** Jalankan *Handshake* di web Next.js 16, tunjukkan *Crypto Inspector* (koordinat titik $(x, y)$ dan *fingerprint* identik), lalu kirim 1 pesan teks dan 1 file gambar/PDF sambil menyorot panel tengah yang hanya melihat *ciphertext*.
* **02:15 – 03:40 (Demo Panel Attacker View):** Tunjukkan secara berurutan: (1) serangan MITM digagalkan oleh ECDSA, (2) manipulasi 1 byte *ciphertext* digagalkan oleh AES-GCM auth tag, dan (3) *Replay Attack* ditolak oleh *sequence check*.
* **03:40 – 04:50 (Benchmark ECC vs RSA & Penutup):** Jalankan halaman Benchmark secara langsung, bacakan angka perbandingan kecepatan *KeyGen* & ukuran kunci P-256 vs RSA-3072, lalu tutup dengan ringkasan kesesuaian hasil pengujian.

---

## 8. Daftar Pustaka & Referensi Teknis Inti (Untuk Laporan)
1. **NIST FIPS 186-5** — *Digital Signature Standard (DSS)* (Spesifikasi resmi kurva P-256 dan ECDSA).
2. **NIST SP 800-56A Rev. 3** — *Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography* (Standar ECDH).
3. **RFC 5869** — *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
4. **NIST SP 800-38D** — *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)*.
5. **Dokumentasi `pyca/cryptography`** — Implementasi referensi primitif ECC di Python.