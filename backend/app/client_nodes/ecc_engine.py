"""
Engine primitif kriptografi ECC (NIST P-256 / secp256r1) untuk Zona 1 (Client Nodes).

Modul ini membungkus operasi murni:
1. Pembangkitan pasangan kunci kurva eliptik P-256 dan ekstraksi koordinat titik (x, y).
2. Tanda tangan digital dan verifikasi ECDSA-SHA256 untuk autentikasi handshake.
3. Pertukaran kunci ECDH untuk membentuk raw shared secret (x_S).
4. Penurunan kunci sesi 256-bit menggunakan HKDF-SHA256 dengan salt per sesi.
5. Enkripsi dan dekripsi terautentikasi AES-256-GCM dengan AAD untuk anti-replay.
"""

import hashlib
import os
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.models.schemas import PointCoordinates


# ==============================================================================
# 1. PEMBANGKITAN KUNCI & EKSTRAKSI KOORDINAT KURVA NIST P-256
# ==============================================================================

def generate_p256_keypair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """Membangkitkan pasangan kunci privat skalar (d) dan publik titik (Q = d*G) di P-256."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_public_key_pem(public_key: ec.EllipticCurvePublicKey) -> str:
    """Mengonversi kunci publik ECC menjadi string format PEM (SubjectPublicKeyInfo)."""
    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem_bytes.decode("utf-8")


def load_public_key_pem(pem_str: str) -> ec.EllipticCurvePublicKey:
    """Memuat ulang objek kunci publik ECC dari string format PEM."""
    key = serialization.load_pem_public_key(pem_str.encode("utf-8"))
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise ValueError("Kunci publik yang dimuat bukan tipe EllipticCurvePublicKey.")
    return key


def serialize_public_key_uncompressed(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """Mengambil representasi 65-byte titik kurva uncompressed X9.62 (0x04 || X || Y)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )


def extract_point_coordinates(public_key: ec.EllipticCurvePublicKey) -> PointCoordinates:
    """
    Mengekstrak koordinat (x, y) dalam heksadesimal 64-karakter (256-bit)
    untuk ditampilkan pada panel ECC Parameter & Coordinate Inspector.
    """
    numbers = public_key.public_numbers()
    x_hex = f"{numbers.x:064X}"
    y_hex = f"{numbers.y:064X}"
    pem_str = serialize_public_key_pem(public_key)
    uncompressed_hex = serialize_public_key_uncompressed(public_key).hex().upper()
    return PointCoordinates(
        curve="NIST P-256 (secp256r1)",
        key_bits=256,
        x_hex=x_hex,
        y_hex=y_hex,
        public_key_pem=pem_str,
        uncompressed_hex=uncompressed_hex,
    )


# ==============================================================================
# 2. AUTENTIKASI IDENTITAS DENGAN ECDSA-SHA256 (ANTI-MITM)
# ==============================================================================

def sign_data_ecdsa(identity_private_key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    """
    Menandatangani payload (mis. kunci publik ephemeral) memakai Identity Private Key.
    Catatan: ec.ECDSA(hashes.SHA256()) otomatis melakukan hash SHA-256 satu kali secara internal.
    """
    return identity_private_key.sign(data, ec.ECDSA(hashes.SHA256()))


def verify_data_ecdsa(
    identity_public_key: ec.EllipticCurvePublicKey,
    data: bytes,
    signature: bytes,
) -> bool:
    """Memverifikasi signature ECDSA; mengembalikan False jika tanda tangan tidak cocok."""
    try:
        identity_public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ==============================================================================
# 3. PERTUKARAN KUNCI ECDH & PENURUNAN KUNCI SESI HKDF-SHA256
# ==============================================================================

def compute_ecdh_shared_secret(
    ephemeral_private_key: ec.EllipticCurvePrivateKey,
    peer_ephemeral_public_key: ec.EllipticCurvePublicKey,
) -> bytes:
    """
    Menghitung titik bersama S = d_self * Q_peer dan mengembalikan koordinat x_S (32 byte)
    sebagai raw shared secret ECDH.
    """
    return ephemeral_private_key.exchange(ec.ECDH(), peer_ephemeral_public_key)


def compute_hkdf_salt(pub_bytes_a: bytes, pub_bytes_b: bytes) -> bytes:
    """
    Menghitung salt HKDF secara deterministik dari kedua kunci publik ephemeral.
    Keduanya diurutkan leksikografis agar Alice dan Bob menghasilkan salt identik tanpa kirim ulang.
    """
    ordered = sorted([pub_bytes_a, pub_bytes_b])
    return hashlib.sha256(ordered[0] + ordered[1]).digest()


def derive_session_key_hkdf(
    raw_shared_secret: bytes,
    salt: bytes,
    info: bytes = b"curveguard-v1",
) -> bytes:
    """Menurunkan kunci simetris AES-256 (32 byte) dari raw shared secret x_S via HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    )
    return hkdf.derive(raw_shared_secret)


def compute_fingerprint(raw_shared_secret: bytes) -> str:
    """Membuat fingerprint 8-karakter hex dari hash x_S untuk verifikasi visual oleh Alice & Bob."""
    digest = hashlib.sha256(raw_shared_secret).hexdigest().upper()
    return f"{digest[:4]}-{digest[4:8]}"


# ==============================================================================
# 4. ENKRIPSI & DEKRIPSI TERAUTENTIKASI AES-256-GCM + HASH SHA-256
# ==============================================================================

def encrypt_aes_gcm(
    session_key: bytes,
    plaintext: bytes,
    seq_id: int,
    sender_id: str,
) -> tuple[bytes, bytes, bytes, str]:
    """
    Mengenkripsi plaintext dengan AES-256-GCM memakai nonce acak 96-bit (12 byte).
    Sequence number (seq_id) dan sender_id diikat ke AAD untuk mencegah replay & spoofing.
    Mengembalikan: (nonce, ciphertext, auth_tag_16_bytes, aad_text).
    """
    nonce = os.urandom(12)
    aad_text = f"{sender_id}:{seq_id}"
    aesgcm = AESGCM(session_key)
    combined = aesgcm.encrypt(nonce, plaintext, aad_text.encode("utf-8"))
    # Pada library cryptography, 16 byte terakhir output AESGCM adalah Authentication Tag
    ciphertext = combined[:-16]
    auth_tag = combined[-16:]
    return nonce, ciphertext, auth_tag, aad_text


def decrypt_aes_gcm(
    session_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    auth_tag: bytes,
    seq_id: int,
    sender_id: str,
) -> bytes:
    """
    Mendekripsi ciphertext sekaligus memvalidasi integritas Authentication Tag AES-256-GCM.
    Akan melempar cryptography.exceptions.InvalidTag jika ada 1 bit saja yang dimodifikasi.
    """
    aad_text = f"{sender_id}:{seq_id}"
    aesgcm = AESGCM(session_key)
    return aesgcm.decrypt(nonce, ciphertext + auth_tag, aad_text.encode("utf-8"))


def compute_sha256_hex(data: bytes) -> str:
    """Menghitung checksum SHA-256 heksadesimal untuk membuktikan keutuhan file setelah transfer."""
    return hashlib.sha256(data).hexdigest()
