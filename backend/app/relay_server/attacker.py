"""
Zona 2: Simulator penyerang (Mallory) di jalur jaringan tidak tepercaya.

ATURAN ISOLASI ZERO-KNOWLEDGE:
Modul ini DILARANG keras mengimpor apa pun dari `app.client_nodes` maupun mengakses
instance ClientNode atau kunci privat Alice/Bob. Semua aksi Mallory hanya bekerja pada
HandshakeOffer publik dan WirePacket yang lewat di jaringan.
"""

import base64
import hashlib
import json
import os
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.models.schemas import HandshakeOffer, PointCoordinates, WirePacket


def _mallory_extract_coords(pub: ec.EllipticCurvePublicKey) -> PointCoordinates:
    """Mengekstrak koordinat (x, y) kunci publik milik penyerang (Mallory) untuk UI."""
    nums = pub.public_numbers()
    pem_str = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    uncompressed = pub.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return PointCoordinates(
        curve="NIST P-256 (secp256r1)",
        key_bits=256,
        x_hex=f"{nums.x:064X}",
        y_hex=f"{nums.y:064X}",
        public_key_pem=pem_str,
        uncompressed_hex=uncompressed.hex().upper(),
    )


def _mallory_derive_key(
    mallory_priv: ec.EllipticCurvePrivateKey,
    mallory_pub_bytes: bytes,
    target_eph_pub_bytes: bytes,
    target_eph_pem: str,
) -> tuple[bytes, str]:
    """
    Menghitung kunci sesi terpisah antara Mallory dan satu korban saat ECDSA dimatikan.
    Mengembalikan (session_key_bytes, fingerprint_hex).
    """
    target_pub = serialization.load_pem_public_key(target_eph_pem.encode("utf-8"))
    if not isinstance(target_pub, ec.EllipticCurvePublicKey):
        raise ValueError("Target key bukan EllipticCurvePublicKey.")

    raw_secret = mallory_priv.exchange(ec.ECDH(), target_pub)
    ordered = sorted([mallory_pub_bytes, target_eph_pub_bytes])
    salt = hashlib.sha256(ordered[0] + ordered[1]).digest()
    session_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"curveguard-v1",
    ).derive(raw_secret)
    digest = hashlib.sha256(raw_secret).hexdigest().upper()
    return session_key, f"{digest[:4]}-{digest[4:8]}"


class AttackerSimulator:
    """
    Mensimulasikan tiga vektor serangan nyata di panel tengah:
    1. MITM (Man-in-the-Middle) saat handshake berlangsung.
    2. Bit-Flipping Tampering (mengubah 1 byte ciphertext saat paket lewat).
    3. Replay Attack (ditrigger lewat endpoint replay di RelayServer).
    """

    def __init__(self) -> None:
        self.mitm_active: bool = False
        self.tamper_next_packet: bool = False
        self.mitm_compromised: bool = False

        # Kunci ephemeral milik Mallory saat menjalankan simulasi MITM
        self._mallory_id_priv: Optional[ec.EllipticCurvePrivateKey] = None
        self._mallory_eph_priv: Optional[ec.EllipticCurvePrivateKey] = None
        self._mallory_eph_pub: Optional[ec.EllipticCurvePublicKey] = None
        self._mallory_eph_bytes: Optional[bytes] = None
        self.mallory_coords: Optional[PointCoordinates] = None

        # Dua kunci sesi terpisah jika MITM sukses (Alice<->Mallory dan Mallory<->Bob)
        self._key_alice_mallory: Optional[bytes] = None
        self._key_mallory_bob: Optional[bytes] = None
        self.fingerprint_am: Optional[str] = None
        self.fingerprint_mb: Optional[str] = None

    def reset_mitm_state(self) -> None:
        """Membersihkan state serangan MITM untuk sesi handshake baru."""
        self.mitm_compromised = False
        self._mallory_id_priv = None
        self._mallory_eph_priv = None
        self._mallory_eph_pub = None
        self._mallory_eph_bytes = None
        self.mallory_coords = None
        self._key_alice_mallory = None
        self._key_mallory_bob = None
        self.fingerprint_am = None
        self.fingerprint_mb = None

    def prepare_mitm_keys(self) -> PointCoordinates:
        """Membangkitkan kunci ephemeral dan identitas palsu milik Mallory."""
        self._mallory_id_priv = ec.generate_private_key(ec.SECP256R1())
        self._mallory_eph_priv = ec.generate_private_key(ec.SECP256R1())
        self._mallory_eph_pub = self._mallory_eph_priv.public_key()
        self._mallory_eph_bytes = self._mallory_eph_pub.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        self.mallory_coords = _mallory_extract_coords(self._mallory_eph_pub)
        return self.mallory_coords

    def forge_handshake_offer(self, original_offer: HandshakeOffer) -> HandshakeOffer:
        """
        Mencegat HandshakeOffer asli dan mengganti kunci publik ephemeral dengan milik Mallory
        serta menandatanganinya memakai kunci privat palsu milik Mallory.
        """
        if (
            self._mallory_id_priv is None
            or self._mallory_eph_pub is None
            or self._mallory_eph_bytes is None
            or self.mallory_coords is None
        ):
            self.prepare_mitm_keys()

        assert self._mallory_id_priv is not None
        assert self._mallory_eph_bytes is not None
        assert self.mallory_coords is not None

        forged_sig = self._mallory_id_priv.sign(
            self._mallory_eph_bytes, ec.ECDSA(hashes.SHA256())
        )
        return HandshakeOffer(
            sender=original_offer.sender,
            ephemeral_pub_pem=self.mallory_coords.public_key_pem,
            ephemeral_pub_b64=base64.b64encode(self._mallory_eph_bytes).decode("ascii"),
            coords=self.mallory_coords,
            signature_hex=forged_sig.hex().upper(),
        )

    def finalize_mitm_bridge(
        self,
        alice_offer: HandshakeOffer,
        bob_offer: HandshakeOffer,
    ) -> None:
        """
        Dipanggil hanya bila handshake berhasil meskipun MITM aktif (mode Tanpa ECDSA).
        Mallory membentuk jembatan dua kunci sesi agar dapat menyadap sekaligus meneruskan pesan.
        """
        assert self._mallory_eph_priv is not None
        assert self._mallory_eph_bytes is not None

        alice_bytes = base64.b64decode(alice_offer.ephemeral_pub_b64.encode("ascii"))
        bob_bytes = base64.b64decode(bob_offer.ephemeral_pub_b64.encode("ascii"))

        self._key_alice_mallory, self.fingerprint_am = _mallory_derive_key(
            self._mallory_eph_priv,
            self._mallory_eph_bytes,
            alice_bytes,
            alice_offer.ephemeral_pub_pem,
        )
        self._key_mallory_bob, self.fingerprint_mb = _mallory_derive_key(
            self._mallory_eph_priv,
            self._mallory_eph_bytes,
            bob_bytes,
            bob_offer.ephemeral_pub_pem,
        )
        self.mitm_compromised = True

    def intercept_wire_packet(
        self, packet: WirePacket
    ) -> tuple[WirePacket, Optional[str], Optional[str]]:
        """
        Memproses paket yang lewat di Relay Server:
        - Jika mitm_compromised aktif: Mallory mendekripsi pesan asli untuk disadap,
          lalu mengenkripsi ulang memakai kunci korban penerima agar pesan tetap sampai.
        - Jika tamper_next_packet aktif: Mallory membalik 1 bit pada byte pertama ciphertext.
        Mengembalikan: (packet_diteruskan, tamper_detail, mitm_intercepted_preview).
        """
        current_packet = packet.model_copy(deep=True)
        mitm_preview: Optional[str] = None
        tamper_detail: Optional[str] = None

        # Simulasi penyadapan MITM aktif (hanya bisa terjadi jika ECDSA dimatikan saat handshake)
        if (
            self.mitm_compromised
            and self._key_alice_mallory is not None
            and self._key_mallory_bob is not None
        ):
            in_key = (
                self._key_alice_mallory
                if current_packet.sender == "alice"
                else self._key_mallory_bob
            )
            out_key = (
                self._key_mallory_bob
                if current_packet.sender == "alice"
                else self._key_alice_mallory
            )
            nonce = bytes.fromhex(current_packet.nonce_hex)
            ciphertext = base64.b64decode(current_packet.ciphertext_b64.encode("ascii"))
            auth_tag = bytes.fromhex(current_packet.auth_tag_hex)
            aad = current_packet.aad_text.encode("utf-8")

            # Dekripsi dengan kunci sesi sisi pengirim untuk membaca isi asli
            plaintext_bytes = AESGCM(in_key).decrypt(nonce, ciphertext + auth_tag, aad)
            envelope = json.loads(plaintext_bytes.decode("utf-8"))
            if envelope.get("type") == "file":
                mitm_preview = f"[DISADAP MALLORY] File: {envelope.get('filename')} ({envelope.get('file_size_bytes')} bytes)"
            else:
                mitm_preview = f"[DISADAP MALLORY] {envelope.get('text', '')}"

            # Enkripsi ulang memakai kunci sisi penerima agar korban tidak sadar sedang disadap
            new_nonce = os.urandom(12)
            re_encrypted = AESGCM(out_key).encrypt(new_nonce, plaintext_bytes, aad)
            new_ct = re_encrypted[:-16]
            new_tag = re_encrypted[-16:]

            current_packet.nonce_hex = new_nonce.hex().upper()
            current_packet.ciphertext_b64 = base64.b64encode(new_ct).decode("ascii")
            current_packet.auth_tag_hex = new_tag.hex().upper()

        # Simulasi manipulasi 1 byte (Bit-Flipping Attack) terhadap ciphertext di tengah jalan
        if self.tamper_next_packet:
            raw_ct = bytearray(base64.b64decode(current_packet.ciphertext_b64.encode("ascii")))
            if len(raw_ct) > 0:
                original_byte = raw_ct[0]
                raw_ct[0] ^= 0x01
                mutated_byte = raw_ct[0]
                tamper_detail = (
                    f"Bit-Flip byte[0]: 0x{original_byte:02X} -> 0x{mutated_byte:02X} "
                    "(1 bit pada ciphertext dimodifikasi sebelum tiba di penerima)"
                )
                current_packet.ciphertext_b64 = base64.b64encode(bytes(raw_ct)).decode("ascii")
            self.tamper_next_packet = False

        return current_packet, tamper_detail, mitm_preview
