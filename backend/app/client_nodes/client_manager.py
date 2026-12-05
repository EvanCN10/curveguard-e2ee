"""
Zona 1: Manajemen node klien terisolasi (Alice dan Bob) untuk protokol E2EE CurveGuard.

Setiap instance ClientNode menyimpan Identity Private Key, Ephemeral Private Key,
session key AES-256-GCM, serta anti-replay window miliknya sendiri secara independen.
Modul ini terpisah total dari Zona 2 (Relay Server).
"""

import base64
from datetime import datetime, timezone
import json
from typing import Literal, Optional
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec

from app.client_nodes import ecc_engine
from app.models.schemas import (
    ClientMessageRecord,
    HandshakeOffer,
    NodeSessionSnapshot,
    WirePacket,
)

# Batas ukuran file maksimal 5 MB sesuai spesifikasi blueprint dan TC-02
MAX_FILE_BYTES = 5 * 1024 * 1024
ALLOWED_EXTENSIONS = {".txt", ".pdf", ".png", ".jpg", ".jpeg"}


def _utc_now_iso() -> str:
    """Mengembalikan stempel waktu UTC format ISO-8601 yang ringkas."""
    return datetime.now(timezone.utc).isoformat()


class ClientNode:
    """
    Representasi satu perangkat pengguna (Alice atau Bob) dalam jaringan E2EE.
    Menyimpan kunci privat di memori internal dan tidak pernah mengekspornya ke Relay.
    """

    def __init__(self, node_id: Literal["alice", "bob"]) -> None:
        # Identitas node dan pasangan kunci jangka panjang ECDSA (Identity Keys)
        self.node_id: Literal["alice", "bob"] = node_id
        self._identity_priv, self.identity_pub = ecc_engine.generate_p256_keypair()
        self._peer_identity_pub: Optional[ec.EllipticCurvePublicKey] = None

        # State sesi ephemeral yang direset setiap handshake baru
        self._ephemeral_priv: Optional[ec.EllipticCurvePrivateKey] = None
        self.ephemeral_pub: Optional[ec.EllipticCurvePublicKey] = None
        self._ephemeral_pub_bytes: Optional[bytes] = None
        self._last_signature_hex: Optional[str] = None

        # Kunci hasil ECDH dan HKDF
        self._raw_shared_secret: Optional[bytes] = None
        self._hkdf_salt: Optional[bytes] = None
        self._session_key: Optional[bytes] = None
        self.fingerprint: Optional[str] = None
        self.session_established: bool = False

        # Penghitung sequence dan daftar nonce untuk pertahanan Anti-Replay
        self._send_seq: int = 0
        self._seen_seq_keys: set[tuple[str, int]] = set()
        self._seen_nonces: set[str] = set()

        # Riwayat pesan lokal serta penyimpanan bytes file terdekripsi untuk unduhan UI
        self.messages: list[ClientMessageRecord] = []
        self._files: dict[str, tuple[str, str, bytes]] = {}

    def set_peer_identity(self, peer_identity_pub: ec.EllipticCurvePublicKey) -> None:
        """Mendaftarkan Identity Public Key lawan bicara yang sudah terverifikasi (pinned)."""
        self._peer_identity_pub = peer_identity_pub

    def reset_session(self, clear_messages: bool = True) -> None:
        """Menghapus kunci ephemeral, kunci sesi, dan anti-replay window saat sesi di-reset."""
        self._ephemeral_priv = None
        self.ephemeral_pub = None
        self._ephemeral_pub_bytes = None
        self._last_signature_hex = None
        self._raw_shared_secret = None
        self._hkdf_salt = None
        self._session_key = None
        self.fingerprint = None
        self.session_established = False
        self._send_seq = 0
        self._seen_seq_keys.clear()
        self._seen_nonces.clear()
        if clear_messages:
            self.messages.clear()
            self._files.clear()

    def create_handshake_offer(self) -> HandshakeOffer:
        """
        Tahap 1 Handshake: Membuat pasangan kunci ephemeral P-256 baru (Forward Secrecy)
        lalu menandatangani public key ephemeral tersebut memakai Identity Key ECDSA.
        """
        self._ephemeral_priv, self.ephemeral_pub = ecc_engine.generate_p256_keypair()
        self._ephemeral_pub_bytes = ecc_engine.serialize_public_key_uncompressed(self.ephemeral_pub)
        ephemeral_pem = ecc_engine.serialize_public_key_pem(self.ephemeral_pub)
        ephemeral_b64 = base64.b64encode(self._ephemeral_pub_bytes).decode("ascii")

        # Tanda tangan ECDSA-SHA256 atas bytes kunci publik ephemeral
        signature_bytes = ecc_engine.sign_data_ecdsa(self._identity_priv, self._ephemeral_pub_bytes)
        self._last_signature_hex = signature_bytes.hex().upper()

        return HandshakeOffer(
            sender=self.node_id,
            ephemeral_pub_pem=ephemeral_pem,
            ephemeral_pub_b64=ephemeral_b64,
            coords=ecc_engine.extract_point_coordinates(self.ephemeral_pub),
            signature_hex=self._last_signature_hex,
        )

    def complete_handshake(
        self,
        peer_offer: HandshakeOffer,
        require_ecdsa: bool = True,
    ) -> tuple[bool, str]:
        """
        Tahap 2 Handshake: Memverifikasi tanda tangan ECDSA lawan (jika aktif),
        menghitung shared secret ECDH (x_S), lalu menurunkan kunci AES-256 via HKDF.
        """
        if self._ephemeral_priv is None or self._ephemeral_pub_bytes is None:
            raise RuntimeError(f"Node {self.node_id} belum membuat handshake offer.")

        peer_eph_bytes = base64.b64decode(peer_offer.ephemeral_pub_b64.encode("ascii"))

        # Verifikasi ECDSA terhadap Identity Public Key asli milik lawan bicara
        if require_ecdsa:
            if self._peer_identity_pub is None:
                self.session_established = False
                return False, "Identity Public Key lawan belum terdaftar."
            sig_bytes = bytes.fromhex(peer_offer.signature_hex)
            is_valid = ecc_engine.verify_data_ecdsa(self._peer_identity_pub, peer_eph_bytes, sig_bytes)
            if not is_valid:
                self._session_key = None
                self._raw_shared_secret = None
                self.fingerprint = None
                self.session_established = False
                return (
                    False,
                    f"Verifikasi ECDSA gagal di sisi {self.node_id.title()}: "
                    "tanda tangan tidak cocok dengan Identity Public Key asli (serangan MITM terdeteksi).",
                )

        # Muat kunci publik ephemeral lawan (bisa berupa kunci asli atau kunci Mallory jika ECDSA mati)
        peer_eph_pub = ecc_engine.load_public_key_pem(peer_offer.ephemeral_pub_pem)

        # Hitung raw shared secret ECDH (koordinat x_S) dan salt deterministik per sesi
        raw_secret = ecc_engine.compute_ecdh_shared_secret(self._ephemeral_priv, peer_eph_pub)
        hkdf_salt = ecc_engine.compute_hkdf_salt(self._ephemeral_pub_bytes, peer_eph_bytes)
        session_key = ecc_engine.derive_session_key_hkdf(raw_secret, hkdf_salt)

        self._raw_shared_secret = raw_secret
        self._hkdf_salt = hkdf_salt
        self._session_key = session_key
        self.fingerprint = ecc_engine.compute_fingerprint(raw_secret)
        self.session_established = True
        self._send_seq = 0
        self._seen_seq_keys.clear()
        self._seen_nonces.clear()
        return True, "Handshake selesai dan kunci sesi AES-256 berhasil dibentuk."

    def encrypt_outgoing_message(
        self,
        recipient_id: Literal["alice", "bob"],
        message_type: Literal["text", "file"],
        plaintext: Optional[str] = None,
        filename: Optional[str] = None,
        mime_type: Optional[str] = None,
        file_bytes: Optional[bytes] = None,
    ) -> tuple[WirePacket, ClientMessageRecord]:
        """
        Mengenkripsi pesan teks atau file secara lokal di sisi pengirim menggunakan AES-256-GCM.
        Relay Server hanya menerima WirePacket berisi nonce, ciphertext, dan auth tag.
        """
        if not self.session_established or self._session_key is None:
            raise ValueError("Sesi E2EE belum aktif. Lakukan handshake terlebih dahulu.")

        # Validasi payload teks vs file sebelum enkripsi
        original_sha256: Optional[str] = None
        file_size: Optional[int] = None
        file_b64: Optional[str] = None
        clean_filename: Optional[str] = None

        if message_type == "text":
            if plaintext is None or not plaintext.strip():
                raise ValueError("Isi pesan teks tidak boleh kosong.")
            envelope = {
                "type": "text",
                "text": plaintext,
            }
        else:
            if file_bytes is None or not filename:
                raise ValueError("File dan nama file wajib disertakan untuk transfer file.")
            if len(file_bytes) > MAX_FILE_BYTES:
                raise ValueError("Ukuran file melebihi batas maksimal 5 MB.")
            lower_name = filename.lower()
            if not any(lower_name.endswith(ext) for ext in ALLOWED_EXTENSIONS):
                raise ValueError("Format file didukung: .txt, .pdf, .png, .jpg.")

            clean_filename = filename
            file_size = len(file_bytes)
            original_sha256 = ecc_engine.compute_sha256_hex(file_bytes)
            file_b64 = base64.b64encode(file_bytes).decode("ascii")
            envelope = {
                "type": "file",
                "text": plaintext or f"Mengirim file {clean_filename}",
                "filename": clean_filename,
                "mime_type": mime_type or "application/octet-stream",
                "file_size_bytes": file_size,
                "sha256": original_sha256,
                "file_b64": file_b64,
            }

        # Naikkan sequence counter dan enkripsi seluruh JSON envelope agar nama file pun tersembunyi
        self._send_seq += 1
        seq_id = self._send_seq
        envelope_bytes = json.dumps(envelope).encode("utf-8")

        nonce, ciphertext, auth_tag, aad_text = ecc_engine.encrypt_aes_gcm(
            session_key=self._session_key,
            plaintext=envelope_bytes,
            seq_id=seq_id,
            sender_id=self.node_id,
        )

        packet_id = f"pkt-{uuid.uuid4().hex[:10]}"
        msg_id = f"msg-{uuid.uuid4().hex[:10]}"
        now_iso = _utc_now_iso()

        wire_packet = WirePacket(
            packet_id=packet_id,
            timestamp=now_iso,
            sender=self.node_id,
            recipient=recipient_id,
            seq_id=seq_id,
            message_type=message_type,
            nonce_hex=nonce.hex().upper(),
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
            auth_tag_hex=auth_tag.hex().upper(),
            aad_text=aad_text,
            payload_bytes_len=len(ciphertext),
            sender_ecdsa_sig_hex=self._last_signature_hex,
        )

        sender_record = ClientMessageRecord(
            message_id=msg_id,
            packet_id=packet_id,
            timestamp=now_iso,
            sender=self.node_id,
            recipient=recipient_id,
            direction="sent",
            seq_id=seq_id,
            message_type=message_type,
            text=envelope.get("text"),
            filename=clean_filename,
            mime_type=mime_type,
            file_size_bytes=file_size,
            original_sha256=original_sha256,
            decrypted_sha256=original_sha256,
            checksum_match=True if message_type == "file" else None,
            status="OK",
        )
        if message_type == "file" and file_bytes is not None and clean_filename is not None:
            self._files[msg_id] = (clean_filename, mime_type or "application/octet-stream", file_bytes)

        self.messages.append(sender_record)
        return wire_packet, sender_record

    def receive_and_decrypt(self, packet: WirePacket) -> tuple[str, ClientMessageRecord, Optional[str]]:
        """
        Memproses paket masuk di sisi penerima:
        1. Cek Anti-Replay (seq_id dan nonce belum pernah dipakai).
        2. Dekripsi dan validasi Authentication Tag AES-256-GCM.
        3. Verifikasi checksum SHA-256 jika tipe payload adalah file.
        """
        if not self.session_established or self._session_key is None:
            raise ValueError("Sesi penerima belum aktif.")

        msg_id = f"msg-{uuid.uuid4().hex[:10]}"
        now_iso = _utc_now_iso()
        seq_key = (packet.sender, packet.seq_id)

        # Langkah 1: Pertahanan Anti-Replay berdasarkan seq_id dan nonce unik
        if seq_key in self._seen_seq_keys or packet.nonce_hex in self._seen_nonces:
            reason = (
                f"Replay Attack ditolak: seq_id={packet.seq_id} dan nonce "
                f"{packet.nonce_hex[:12]}... sudah tercatat pernah diproses."
            )
            rejected = ClientMessageRecord(
                message_id=msg_id,
                packet_id=packet.packet_id,
                timestamp=now_iso,
                sender=packet.sender,
                recipient=packet.recipient,
                direction="received",
                seq_id=packet.seq_id,
                message_type=packet.message_type,
                text=None,
                status="REJECTED_REPLAY_DETECTED",
                error_reason=reason,
            )
            self.messages.append(rejected)
            return "REJECTED_REPLAY_DETECTED", rejected, reason

        # Langkah 2: Dekripsi AES-256-GCM dan validasi Authentication Tag
        try:
            nonce = bytes.fromhex(packet.nonce_hex)
            ciphertext = base64.b64decode(packet.ciphertext_b64.encode("ascii"))
            auth_tag = bytes.fromhex(packet.auth_tag_hex)
            plaintext_bytes = ecc_engine.decrypt_aes_gcm(
                session_key=self._session_key,
                nonce=nonce,
                ciphertext=ciphertext,
                auth_tag=auth_tag,
                seq_id=packet.seq_id,
                sender_id=packet.sender,
            )
        except InvalidTag:
            reason = (
                "Dekripsi gagal (InvalidTag): Authentication Tag AES-256-GCM tidak valid "
                "karena ciphertext telah dimodifikasi di tengah jalan."
            )
            rejected = ClientMessageRecord(
                message_id=msg_id,
                packet_id=packet.packet_id,
                timestamp=now_iso,
                sender=packet.sender,
                recipient=packet.recipient,
                direction="received",
                seq_id=packet.seq_id,
                message_type=packet.message_type,
                text=None,
                status="REJECTED_TAMPERED",
                error_reason=reason,
            )
            self.messages.append(rejected)
            return "REJECTED_TAMPERED", rejected, reason

        # Catat seq_id dan nonce hanya jika paket lolos dekripsi dan autentikasi
        self._seen_seq_keys.add(seq_key)
        self._seen_nonces.add(packet.nonce_hex)

        # Langkah 3: Ekstrak isi pesan / file dari JSON envelope dan hitung ulang SHA-256
        envelope = json.loads(plaintext_bytes.decode("utf-8"))
        msg_type: Literal["text", "file"] = envelope.get("type", "text")

        if msg_type == "file":
            file_b64 = envelope.get("file_b64", "")
            decoded_bytes = base64.b64decode(file_b64.encode("ascii"))
            decrypted_sha256 = ecc_engine.compute_sha256_hex(decoded_bytes)
            original_sha256 = envelope.get("sha256")
            filename = envelope.get("filename", "downloaded_file")
            mime_type = envelope.get("mime_type", "application/octet-stream")
            checksum_match = decrypted_sha256 == original_sha256

            self._files[msg_id] = (filename, mime_type, decoded_bytes)
            ok_record = ClientMessageRecord(
                message_id=msg_id,
                packet_id=packet.packet_id,
                timestamp=now_iso,
                sender=packet.sender,
                recipient=packet.recipient,
                direction="received",
                seq_id=packet.seq_id,
                message_type="file",
                text=envelope.get("text"),
                filename=filename,
                mime_type=mime_type,
                file_size_bytes=len(decoded_bytes),
                original_sha256=original_sha256,
                decrypted_sha256=decrypted_sha256,
                checksum_match=checksum_match,
                status="OK",
            )
        else:
            ok_record = ClientMessageRecord(
                message_id=msg_id,
                packet_id=packet.packet_id,
                timestamp=now_iso,
                sender=packet.sender,
                recipient=packet.recipient,
                direction="received",
                seq_id=packet.seq_id,
                message_type="text",
                text=envelope.get("text", ""),
                status="OK",
            )

        self.messages.append(ok_record)
        return "DECRYPTED_OK", ok_record, None

    def get_file(self, message_id: str) -> Optional[tuple[str, str, bytes]]:
        """Mengambil bytes file lokal milik node ini untuk diunduh dari browser."""
        return self._files.get(message_id)

    def get_snapshot(self) -> NodeSessionSnapshot:
        """Menghasilkan snapshot parameter ECC untuk panel Inspector di frontend."""
        id_coords = ecc_engine.extract_point_coordinates(self.identity_pub)
        eph_coords = (
            ecc_engine.extract_point_coordinates(self.ephemeral_pub)
            if self.ephemeral_pub is not None
            else None
        )
        return NodeSessionSnapshot(
            node_id=self.node_id,
            identity_short_id=id_coords.x_hex[:12],
            identity_coords=id_coords,
            ephemeral_coords=eph_coords,
            signature_hex=self._last_signature_hex,
            fingerprint=self.fingerprint,
            raw_shared_secret_hex=(
                self._raw_shared_secret.hex().upper()
                if self._raw_shared_secret is not None
                else None
            ),
            hkdf_salt_hex=(
                self._hkdf_salt.hex().upper()
                if self._hkdf_salt is not None
                else None
            ),
            session_key_hex=(
                self._session_key.hex().upper()
                if self._session_key is not None
                else None
            ),
            session_established=self.session_established,
        )


class ClientRegistry:
    """
    Pengelola dua instance terisolasi: Alice (Client A) dan Bob (Client B).
    Keduanya saling mengenal Identity Public Key jangka panjang satu sama lain.
    """

    def __init__(self) -> None:
        self.alice = ClientNode("alice")
        self.bob = ClientNode("bob")
        self.alice.set_peer_identity(self.bob.identity_pub)
        self.bob.set_peer_identity(self.alice.identity_pub)

    def get_node(self, node_id: Literal["alice", "bob"]) -> ClientNode:
        """Mengembalikan instance ClientNode sesuai nama node."""
        return self.alice if node_id == "alice" else self.bob

    def reset_all(self) -> None:
        """Mereset sesi Alice dan Bob secara bersamaan."""
        self.alice.reset_session(clear_messages=True)
        self.bob.reset_session(clear_messages=True)
