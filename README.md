# CurveGuard (`curveguard-e2ee`)

End-to-End Encrypted (E2EE) Chat & File Transfer platform berbasis **Elliptic Curve Cryptography (`NIST P-256 / secp256r1`)** yang memadukan **ECDH + ECDSA + HKDF-SHA256 + AES-256-GCM**, panel **Untrusted Zero-Knowledge Relay / Attacker View**, serta **Benchmark Lab ECC vs RSA**.

## Arsitektur 3 Zona

1. **Zona 1 (`backend/app/client_nodes/`):** Engine kriptografi terisolasi untuk **Alice** dan **Bob**. Seluruh operasi `KeyGen`, `ECDSA Sign/Verify`, `ECDH`, `HKDF`, dan `AES-256-GCM` berjalan secara lokal pada masing-masing `ClientNode`.
2. **Zona 2 (`backend/app/relay_server/`):** Server perantara *untrusted* yang secara struktural tidak mengimpor `client_nodes` maupun mengakses kunci privat. Dilengkapi `AttackerSimulator` untuk simulasi MITM, Bit-Flipping Tampering, dan Replay Attack.
3. **Zona 3 (`frontend/`):** Antarmuka Next.js 16 (App Router) dengan tata letak split-screen 3 kolom (`Alice | Relay & Attacker | Bob`), ECC Coordinate Inspector, serta halaman `/benchmark`.

## Cara Menjalankan Proyek

### 1. Backend Python (FastAPI)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PYTHONPATH = "."
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

Untuk menjalankan suite pengujian keamanan (TC-01 hingga TC-06 + pengecekan batas Zero-Knowledge):

```powershell
cd backend
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe -m pytest tests\test_security_suite.py -v
```

### 2. Frontend Next.js 16

```powershell
cd frontend
pnpm install
pnpm dev
```

Buka `http://localhost:3000` di browser.

## Matriks Pengujian yang Didukung

- **TC-01:** Handshake normal dengan ECDSA aktif dan kecocokan *fingerprint* $x_S$.
- **TC-02:** Kirim pesan teks & file terenkripsi (`.txt`, `.pdf`, `.png`, `.jpg` hingga 5 MB) dengan verifikasi SHA-256 identik.
- **TC-03:** Simulasi MITM (*Tanpa ECDSA* tersadap oleh Mallory vs *Dengan ECDSA* diblokir otomatis).
- **TC-04:** Simulasi *Bit-Flipping* (ubah 1 byte ciphertext) ditolak AES-256-GCM (`InvalidTag`).
- **TC-05:** Simulasi *Replay Attack* ditolak oleh pengecekan `seq_id` dan `nonce`.
- **TC-06:** Benchmark kuantitatif ECC P-256 vs RSA-2048 vs RSA-3072.
