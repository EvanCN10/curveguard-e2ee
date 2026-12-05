"""
Router API REST dan WebSocket untuk aplikasi CurveGuard E2EE.

Menghubungkan Zona 1 (ClientRegistry), Zona 2 (RelayServer & AttackerSimulator),
serta modul Benchmark tanpa mencampur kunci privat klien ke dalam Relay Server.
"""

import asyncio
import base64
from datetime import datetime, timezone
from typing import Literal
import uuid

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import Response

from app.benchmarks.ecc_vs_rsa import run_ecc_vs_rsa_benchmark
from app.client_nodes.client_manager import ClientRegistry
from app.models.schemas import (
    AttackerConfigRequest,
    AttackerConfigResponse,
    BenchmarkRequest,
    BenchmarkResponse,
    HandshakeStep,
    ReplayResponse,
    SendMessageRequest,
    SendMessageResponse,
    SessionInitRequest,
    SessionInitResponse,
    WorkspaceStateResponse,
)
from app.relay_server.attacker import AttackerSimulator
from app.relay_server.relay import RelayServer

router = APIRouter()

# ==============================================================================
# STATE SINGLETON TERISOLASI (ZONA 1 DAN ZONA 2)
# ==============================================================================

clients = ClientRegistry()
relay = RelayServer()
attacker = AttackerSimulator()


def _build_idle_session() -> SessionInitResponse:
    """Membentuk respons state awal sebelum handshake pertama dijalankan."""
    return SessionInitResponse(
        status="IDLE",
        ecdsa_enabled=True,
        mitm_attack=attacker.mitm_active,
        mitm_compromised=False,
        steps=[],
        alice=clients.alice.get_snapshot(),
        bob=clients.bob.get_snapshot(),
    )


_last_session: SessionInitResponse = _build_idle_session()


# ==============================================================================
# 1. HEALTH CHECK & STATE WORKSPACE
# ==============================================================================

@router.get("/api/health")
def health_check() -> dict[str, str]:
    """Endpoint pemeriksaan status backend FastAPI."""
    return {"status": "ok", "service": "curveguard-e2ee"}


@router.get("/api/state", response_model=WorkspaceStateResponse)
def get_workspace_state() -> WorkspaceStateResponse:
    """Mengembalikan seluruh state terkini agar UI tetap sinkron saat halaman dimuat ulang."""
    return WorkspaceStateResponse(
        session=_last_session,
        alice_messages=clients.alice.messages,
        bob_messages=clients.bob.messages,
        relay_logs=relay.wire_logs,
        attacker_config=AttackerConfigResponse(
            mitm_active=attacker.mitm_active,
            tamper_next_packet=attacker.tamper_next_packet,
            mitm_compromised=attacker.mitm_compromised,
        ),
    )


# ==============================================================================
# 2. HANDSHAKE SESI E2EE (ECDH + ECDSA) & RESET
# ==============================================================================

@router.post("/api/session/init", response_model=SessionInitResponse)
async def initialize_session(req: SessionInitRequest) -> SessionInitResponse:
    """
    Menjalankan protokol Authenticated Key Exchange (ECDH + ECDSA) antara Alice dan Bob.
    Jika mitm_attack=True, Mallory mencegat paket handshake dan mengganti kunci publik ephemeral.
    """
    global _last_session

    # Reset sesi lama pada kedua node, relay, dan state MITM penyerang
    clients.reset_all()
    relay.reset()
    attacker.reset_mitm_state()
    attacker.mitm_active = req.mitm_attack

    steps: list[HandshakeStep] = []

    # Langkah 1: Alice & Bob membangkitkan ephemeral keypair dan tanda tangan ECDSA
    alice_offer = clients.alice.create_handshake_offer()
    bob_offer = clients.bob.create_handshake_offer()

    steps.append(
        HandshakeStep(
            step_number=1,
            actor="Alice & Bob",
            title="Pembangkitan Ephemeral Keypair (NIST P-256)",
            detail=(
                f"Alice membuat Q_A,eph (x={alice_offer.coords.x_hex[:10]}...) "
                f"dan Bob membuat Q_B,eph (x={bob_offer.coords.x_hex[:10]}...)."
            ),
            status="ok",
        )
    )

    if req.ecdsa_enabled:
        steps.append(
            HandshakeStep(
                step_number=2,
                actor="Alice & Bob",
                title="Penandatanganan Ephemeral Key via ECDSA-SHA256",
                detail="Masing-masing node menandatangani public key ephemeral dengan Identity Private Key.",
                status="ok",
            )
        )
    else:
        steps.append(
            HandshakeStep(
                step_number=2,
                actor="Protokol",
                title="Mode Tanpa ECDSA (Rentan MITM)",
                detail="Verifikasi tanda tangan ECDSA dinonaktifkan untuk simulasi perbandingan keamanan.",
                status="warning",
            )
        )

    # Langkah 3: Transmisi lewat Relay Server (dicegat Mallory jika mitm_attack=True)
    mallory_coords = None
    if req.mitm_attack:
        mallory_coords = attacker.prepare_mitm_keys()
        delivered_to_bob = attacker.forge_handshake_offer(alice_offer)
        delivered_to_alice = attacker.forge_handshake_offer(bob_offer)
        steps.append(
            HandshakeStep(
                step_number=3,
                actor="Mallory (Relay Attacker)",
                title="Intersepsi MITM pada Jalur Relay",
                detail=(
                    f"Mallory mencegat handshake dan menukar kunci publik asli dengan Q_M,eph "
                    f"(x={mallory_coords.x_hex[:10]}...)."
                ),
                status="warning",
            )
        )
    else:
        delivered_to_bob = alice_offer
        delivered_to_alice = bob_offer
        steps.append(
            HandshakeStep(
                step_number=3,
                actor="Relay Server",
                title="Penerusan Kunci Publik Ephemeral",
                detail="Relay meneruskan kunci publik dan signature tanpa akses ke kunci privat.",
                status="ok",
            )
        )

    # Langkah 4: Verifikasi ECDSA & Perhitungan ECDH di kedua sisi
    bob_ok, bob_msg = clients.bob.complete_handshake(
        delivered_to_bob, require_ecdsa=req.ecdsa_enabled
    )
    alice_ok, alice_msg = clients.alice.complete_handshake(
        delivered_to_alice, require_ecdsa=req.ecdsa_enabled
    )

    if not bob_ok or not alice_ok:
        error_reason = bob_msg if not bob_ok else alice_msg
        steps.append(
            HandshakeStep(
                step_number=4,
                actor="Alice & Bob",
                title="Handshake Dibatalkan: MITM Terdeteksi oleh ECDSA",
                detail=error_reason,
                status="error",
            )
        )
        _last_session = SessionInitResponse(
            status="ABORTED_MITM_DETECTED",
            ecdsa_enabled=req.ecdsa_enabled,
            mitm_attack=req.mitm_attack,
            mitm_compromised=False,
            steps=steps,
            alice=clients.alice.get_snapshot(),
            bob=clients.bob.get_snapshot(),
            mallory_coords=mallory_coords,
            error_detail=error_reason,
        )
        await relay.broadcast_event("session_updated", _last_session.model_dump())
        return _last_session

    # Jika ECDSA mati namun MITM aktif, Mallory membangun jembatan dua arah
    if req.mitm_attack:
        attacker.finalize_mitm_bridge(alice_offer, bob_offer)
        steps.append(
            HandshakeStep(
                step_number=4,
                actor="Mallory + Korban",
                title="Sesi Terbentuk dalam Kondisi Tersadap (MITM Compromised)",
                detail=(
                    f"Alice berbagi kunci dengan Mallory (FP: {clients.alice.fingerprint}), "
                    f"sementara Bob berbagi kunci berbeda dengan Mallory (FP: {clients.bob.fingerprint})."
                ),
                status="warning",
            )
        )
        session_status: Literal[
            "ESTABLISHED", "ESTABLISHED_MITM_COMPROMISED", "ABORTED_MITM_DETECTED"
        ] = "ESTABLISHED_MITM_COMPROMISED"
    else:
        steps.append(
            HandshakeStep(
                step_number=4,
                actor="Alice & Bob",
                title="ECDH Shared Secret & HKDF-SHA256 Berhasil",
                detail=(
                    f"Tanda tangan ECDSA valid. Alice & Bob menurunkan kunci AES-256 identik "
                    f"dengan Fingerprint {clients.alice.fingerprint}."
                ),
                status="ok",
            )
        )
        session_status = "ESTABLISHED"

    _last_session = SessionInitResponse(
        status=session_status,
        ecdsa_enabled=req.ecdsa_enabled,
        mitm_attack=req.mitm_attack,
        mitm_compromised=attacker.mitm_compromised,
        steps=steps,
        alice=clients.alice.get_snapshot(),
        bob=clients.bob.get_snapshot(),
        mallory_coords=mallory_coords,
        mallory_alice_fingerprint=attacker.fingerprint_am,
        mallory_bob_fingerprint=attacker.fingerprint_mb,
    )
    await relay.broadcast_event("session_updated", _last_session.model_dump())
    return _last_session


@router.post("/api/session/reset", response_model=WorkspaceStateResponse)
async def reset_workspace() -> WorkspaceStateResponse:
    """Mereset seluruh riwayat pesan, log wire packet, dan status serangan."""
    global _last_session
    clients.reset_all()
    relay.reset()
    attacker.tamper_next_packet = False
    attacker.mitm_active = False
    attacker.reset_mitm_state()
    _last_session = _build_idle_session()
    state = get_workspace_state()
    await relay.broadcast_event("session_reset", state.model_dump())
    return state


# ==============================================================================
# 3. PENGIRIMAN PESAN TEKS & TRANSFER FILE TERENKRIPSI
# ==============================================================================

@router.post("/api/messages/send", response_model=SendMessageResponse)
async def send_encrypted_message(req: SendMessageRequest) -> SendMessageResponse:
    """
    Alur E2EE penuh:
    1. Zona 1 (Pengirim) mengenkripsi pesan/file secara lokal menjadi WirePacket.
    2. Zona 2 (Relay/Attacker) meneruskan WirePacket (plus simulasi MITM/Tamper bila aktif).
    3. Zona 1 (Penerima) memvalidasi anti-replay, tag AES-GCM, dan checksum SHA-256.
    """
    sender_node = clients.get_node(req.sender)
    recipient_id: Literal["alice", "bob"] = "bob" if req.sender == "alice" else "alice"
    recipient_node = clients.get_node(recipient_id)

    if not sender_node.session_established or not recipient_node.session_established:
        raise HTTPException(
            status_code=400,
            detail="Sesi E2EE belum aktif. Jalankan Initialize Session terlebih dahulu.",
        )

    # Decode file base64 jika mengirim lampiran
    file_bytes: bytes | None = None
    if req.message_type == "file":
        if not req.file_base64:
            raise HTTPException(status_code=400, detail="Data file Base64 tidak ditemukan.")
        try:
            file_bytes = base64.b64decode(req.file_base64.encode("ascii"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Format Base64 file tidak valid: {exc}")

    # Tahap 1: Enkripsi lokal di pengirim
    try:
        wire_packet, sender_record = sender_node.encrypt_outgoing_message(
            recipient_id=recipient_id,
            message_type=req.message_type,
            plaintext=req.plaintext,
            filename=req.filename,
            mime_type=req.mime_type,
            file_bytes=file_bytes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Tahap 2: Lewat Relay Server & AttackerSimulator
    forwarded_packet, tamper_detail, mitm_preview = attacker.intercept_wire_packet(wire_packet)

    # Tahap 3: Penerima memverifikasi dan mendekripsi
    decrypt_status, receiver_record, error_detail = recipient_node.receive_and_decrypt(
        forwarded_packet
    )

    if decrypt_status == "REJECTED_TAMPERED":
        relay_status = "REJECTED_TAMPERED"
    elif decrypt_status == "REJECTED_REPLAY_DETECTED":
        relay_status = "REJECTED_REPLAY_DETECTED"
    elif mitm_preview is not None:
        relay_status = "MITM_INTERCEPTED"
    else:
        relay_status = "DELIVERED"

    wire_log = relay.record_wire_packet(
        packet=forwarded_packet,
        delivery_status=relay_status,
        tamper_detail=tamper_detail,
        mitm_intercepted_preview=mitm_preview,
    )

    await relay.broadcast_event(
        "wire_packet",
        {
            "wire_log": wire_log.model_dump(),
            "sender_record": sender_record.model_dump(),
            "receiver_record": receiver_record.model_dump(),
            "attacker_config": {
                "mitm_active": attacker.mitm_active,
                "tamper_next_packet": attacker.tamper_next_packet,
                "mitm_compromised": attacker.mitm_compromised,
            },
        },
    )

    return SendMessageResponse(
        packet_id=forwarded_packet.packet_id,
        wire_log=wire_log,
        delivery_status=decrypt_status,
        sender_record=sender_record,
        receiver_record=receiver_record,
        error_detail=error_detail,
    )


@router.get("/api/files/{node_id}/{message_id}")
def download_node_file(node_id: Literal["alice", "bob"], message_id: str) -> Response:
    """Mengunduh file terdekripsi yang tersimpan di penyimpanan lokal node klien."""
    node = clients.get_node(node_id)
    file_entry = node.get_file(message_id)
    if file_entry is None:
        raise HTTPException(status_code=404, detail="File tidak ditemukan di node tersebut.")

    filename, mime_type, content_bytes = file_entry
    safe_filename = filename.replace('"', "")
    return Response(
        content=content_bytes,
        media_type=mime_type,
        headers={"Content-Disposition": f'attachment; filename="{safe_filename}"'},
    )


# ==============================================================================
# 4. KONTROL ATTACKER SIMULATOR, REPLAY ATTACK, DAN LOG RELAY
# ==============================================================================

@router.post("/api/attacker/config", response_model=AttackerConfigResponse)
async def configure_attacker(req: AttackerConfigRequest) -> AttackerConfigResponse:
    """Mengaktifkan atau menonaktifkan mode MITM dan Tampering pada panel tengah."""
    if req.mitm_active is not None:
        attacker.mitm_active = req.mitm_active
    if req.tamper_next_packet is not None:
        attacker.tamper_next_packet = req.tamper_next_packet

    config = AttackerConfigResponse(
        mitm_active=attacker.mitm_active,
        tamper_next_packet=attacker.tamper_next_packet,
        mitm_compromised=attacker.mitm_compromised,
    )
    await relay.broadcast_event("attacker_config", config.model_dump())
    return config


@router.post("/api/attacker/replay/{packet_id}", response_model=ReplayResponse)
async def replay_packet(packet_id: str) -> ReplayResponse:
    """
    Mengirim ulang WirePacket lama dari log Relay Server ke node penerima
    untuk membuktikan mekanisme pertahanan Anti-Replay (seq_id + nonce).
    """
    original_packet = relay.get_packet(packet_id)
    if original_packet is None:
        raise HTTPException(status_code=404, detail="Paket target untuk replay tidak ditemukan.")

    recipient_node = clients.get_node(original_packet.recipient)
    if not recipient_node.session_established:
        raise HTTPException(status_code=400, detail="Sesi penerima belum aktif.")

    replayed_packet = original_packet.model_copy(deep=True)
    replayed_packet.packet_id = f"rpl-{uuid.uuid4().hex[:8]}"
    replayed_packet.timestamp = datetime.now(timezone.utc).isoformat()

    decrypt_status, receiver_record, error_detail = recipient_node.receive_and_decrypt(
        replayed_packet
    )
    reason = error_detail or "Paket diproses."

    wire_log = relay.record_wire_packet(
        packet=replayed_packet,
        delivery_status=(
            "REJECTED_REPLAY_DETECTED"
            if decrypt_status == "REJECTED_REPLAY_DETECTED"
            else "REJECTED_TAMPERED"
        ),
        replay_of_packet_id=packet_id,
    )

    await relay.broadcast_event(
        "wire_packet",
        {
            "wire_log": wire_log.model_dump(),
            "receiver_record": receiver_record.model_dump(),
        },
    )

    return ReplayResponse(
        replayed_packet_id=replayed_packet.packet_id,
        original_packet_id=packet_id,
        delivery_status=decrypt_status,
        reason=reason,
        wire_log=wire_log,
        receiver_record=receiver_record,
    )


@router.get("/api/relay/logs")
def get_relay_logs():
    """Mengambil seluruh riwayat wire packet mentah yang tercatat di Relay Server."""
    return relay.wire_logs


# ==============================================================================
# 5. BENCHMARK KUANTITATIF (ECC P-256 VS RSA-2048 & RSA-3072)
# ==============================================================================

@router.post("/api/benchmark/run", response_model=BenchmarkResponse)
async def run_benchmark(req: BenchmarkRequest) -> BenchmarkResponse:
    """Menjalankan benchmark ECC vs RSA pada worker thread agar event loop tetap responsif."""
    return await asyncio.to_thread(run_ecc_vs_rsa_benchmark, req.iterations)


# ==============================================================================
# 6. WEBSOCKET LIVE FEED UNTUK PANEL TENGAH
# ==============================================================================

@router.websocket("/ws/relay")
async def relay_websocket(websocket: WebSocket) -> None:
    """Menjaga koneksi WebSocket untuk pembaruan real-time pada panel UI."""
    await relay.connect(websocket)
    try:
        while True:
            # Tunggu pesan keepalive atau ping dari klien tanpa memblokir
            await websocket.receive_text()
    except WebSocketDisconnect:
        relay.disconnect(websocket)
    except Exception:
        relay.disconnect(websocket)
