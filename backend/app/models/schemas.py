"""
Skema Pydantic v2 untuk kontrak data antara Client Nodes, Relay Server, dan API.

Seluruh pertukaran paket melalui Relay Server dibatasi hanya pada tipe data publik
(kunci publik, signature, nonce, ciphertext, auth tag, dan seq_id) tanpa kunci privat.
"""

from typing import Literal, Optional
from pydantic import BaseModel, Field


# ==============================================================================
# 1. SKEMA KOORDINAT & HANDSHAKE ECC (ECDH + ECDSA)
# ==============================================================================

class PointCoordinates(BaseModel):
    """Representasi titik kurva eliptik (x, y) pada NIST P-256 untuk Inspector."""

    curve: str = "NIST P-256 (secp256r1)"
    key_bits: int = 256
    x_hex: str
    y_hex: str
    public_key_pem: str
    uncompressed_hex: str


class HandshakeOffer(BaseModel):
    """Paket publik ephemeral key dan tanda tangan ECDSA yang dikirim saat handshake."""

    sender: Literal["alice", "bob", "mallory"]
    ephemeral_pub_pem: str
    ephemeral_pub_b64: str
    coords: PointCoordinates
    signature_hex: str


class HandshakeStep(BaseModel):
    """Catatan satu tahap proses handshake untuk ditampilkan di Handshake Modal."""

    step_number: int
    actor: str
    title: str
    detail: str
    status: Literal["ok", "warning", "error"]


class NodeSessionSnapshot(BaseModel):
    """Ringkasan state kriptografi satu ClientNode (Alice atau Bob) untuk inspeksi."""

    node_id: Literal["alice", "bob"]
    identity_short_id: str
    identity_coords: PointCoordinates
    ephemeral_coords: Optional[PointCoordinates] = None
    signature_hex: Optional[str] = None
    fingerprint: Optional[str] = None
    raw_shared_secret_hex: Optional[str] = None
    hkdf_salt_hex: Optional[str] = None
    session_key_hex: Optional[str] = None
    session_established: bool = False


class SessionInitRequest(BaseModel):
    """Permintaan inisialisasi sesi handshake ECDH + ECDSA dari UI."""

    ecdsa_enabled: bool = True
    mitm_attack: bool = False


class SessionInitResponse(BaseModel):
    """Hasil lengkap handshake sesi E2EE beserta status keamanan dan trace langkah."""

    status: Literal[
        "IDLE",
        "ESTABLISHED",
        "ESTABLISHED_MITM_COMPROMISED",
        "ABORTED_MITM_DETECTED",
    ]
    ecdsa_enabled: bool
    mitm_attack: bool
    mitm_compromised: bool
    steps: list[HandshakeStep] = Field(default_factory=list)
    alice: NodeSessionSnapshot
    bob: NodeSessionSnapshot
    mallory_coords: Optional[PointCoordinates] = None
    mallory_alice_fingerprint: Optional[str] = None
    mallory_bob_fingerprint: Optional[str] = None
    error_detail: Optional[str] = None


# ==============================================================================
# 2. SKEMA WIRE PACKET (ZONA RELAY / ZERO-KNOWLEDGE) & RECORD CLIENT
# ==============================================================================

class WirePacket(BaseModel):
    """
    Paket data yang melintas di Untrusted Relay Server.
    Seluruh isi pesan dan metadata sensitif (seperti nama file) dienkripsi di dalam
    ciphertext AES-256-GCM sehingga Relay Server benar-benar zero-knowledge.
    """

    packet_id: str
    timestamp: str
    sender: Literal["alice", "bob"]
    recipient: Literal["alice", "bob"]
    seq_id: int
    message_type: Literal["text", "file"]
    nonce_hex: str
    ciphertext_b64: str
    auth_tag_hex: str
    aad_text: str
    payload_bytes_len: int
    sender_ecdsa_sig_hex: Optional[str] = None


class WirePacketLog(BaseModel):
    """Log paket mentah di Relay Server beserta status pengiriman dan hasil serangan."""

    packet: WirePacket
    delivery_status: Literal[
        "DELIVERED",
        "REJECTED_TAMPERED",
        "REJECTED_REPLAY_DETECTED",
        "MITM_INTERCEPTED",
    ]
    tamper_detail: Optional[str] = None
    replay_of_packet_id: Optional[str] = None
    mitm_intercepted_preview: Optional[str] = None


class ClientMessageRecord(BaseModel):
    """Catatan pesan/file lokal di sisi pengirim atau penerima (sudah terdekripsi jika valid)."""

    message_id: str
    packet_id: str
    timestamp: str
    sender: Literal["alice", "bob"]
    recipient: Literal["alice", "bob"]
    direction: Literal["sent", "received"]
    seq_id: int
    message_type: Literal["text", "file"]
    text: Optional[str] = None
    filename: Optional[str] = None
    mime_type: Optional[str] = None
    file_size_bytes: Optional[int] = None
    original_sha256: Optional[str] = None
    decrypted_sha256: Optional[str] = None
    checksum_match: Optional[bool] = None
    status: Literal["OK", "REJECTED_TAMPERED", "REJECTED_REPLAY_DETECTED"]
    error_reason: Optional[str] = None


class SendMessageRequest(BaseModel):
    """Payload permintaan pengiriman pesan teks atau file terenkripsi dari klien."""

    sender: Literal["alice", "bob"]
    message_type: Literal["text", "file"] = "text"
    plaintext: Optional[str] = None
    filename: Optional[str] = None
    mime_type: Optional[str] = None
    file_base64: Optional[str] = None


class SendMessageResponse(BaseModel):
    """Respons API setelah pesan dienkripsi, dikirim lewat relay, dan diproses penerima."""

    packet_id: str
    wire_log: WirePacketLog
    delivery_status: str
    sender_record: ClientMessageRecord
    receiver_record: ClientMessageRecord
    error_detail: Optional[str] = None


# ==============================================================================
# 3. SKEMA ATTACKER SIMULATOR & REPLAY ATTACK
# ==============================================================================

class AttackerConfigRequest(BaseModel):
    """Pengaturan mode serangan aktif di panel tengah (Mallory / Attacker View)."""

    mitm_active: Optional[bool] = None
    tamper_next_packet: Optional[bool] = None


class AttackerConfigResponse(BaseModel):
    """Status konfigurasi serangan yang sedang aktif di AttackerSimulator."""

    mitm_active: bool
    tamper_next_packet: bool
    mitm_compromised: bool


class ReplayResponse(BaseModel):
    """Hasil pengujian Replay Attack saat paket lama dikirim ulang ke penerima."""

    replayed_packet_id: str
    original_packet_id: str
    delivery_status: str
    reason: str
    wire_log: WirePacketLog
    receiver_record: ClientMessageRecord


# ==============================================================================
# 4. SKEMA BENCHMARK KUANTITATIF (ECC P-256 VS RSA-2048 & RSA-3072)
# ==============================================================================

class BenchmarkRequest(BaseModel):
    """Parameter jumlah iterasi untuk pengujian performa ECC vs RSA."""

    iterations: int = Field(default=100, ge=1, le=200)


class BenchmarkAlgorithmResult(BaseModel):
    """Metrik rata-rata waktu (ms) dan ukuran payload (byte) untuk satu algoritma."""

    algorithm: str
    security_level_bits: int
    iterations: int
    keygen_avg_ms: float
    sign_avg_ms: float
    ecdh_avg_ms: Optional[float] = None
    verify_avg_ms: float
    public_key_der_bytes: int
    public_key_raw_bytes: int
    signature_bytes: int


class BenchmarkSummary(BaseModel):
    """Ringkasan rasio perbandingan terukur antara ECC P-256 dan RSA-3072."""

    keygen_speedup_vs_rsa3072: float
    sign_speedup_vs_rsa3072: float
    pubkey_der_reduction_vs_rsa3072_pct: float
    signature_reduction_vs_rsa3072_pct: float


class BenchmarkResponse(BaseModel):
    """Output lengkap endpoint benchmark untuk ditampilkan pada tabel dan grafik."""

    iterations: int
    total_elapsed_ms: float
    results: list[BenchmarkAlgorithmResult]
    summary: BenchmarkSummary


# ==============================================================================
# 5. SKEMA STATE WORKSPACE TERPADU
# ==============================================================================

class WorkspaceStateResponse(BaseModel):
    """Snapshot seluruh state workspace agar frontend dapat sinkron saat dimuat ulang."""

    session: SessionInitResponse
    alice_messages: list[ClientMessageRecord]
    bob_messages: list[ClientMessageRecord]
    relay_logs: list[WirePacketLog]
    attacker_config: AttackerConfigResponse
