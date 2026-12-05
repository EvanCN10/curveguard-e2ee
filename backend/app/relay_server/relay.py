"""
Zona 2: Untrusted Zero-Knowledge Relay Server & WebSocket Broadcaster.

ATURAN ISOLASI ZERO-KNOWLEDGE:
Modul ini HANYA menerima, mencatat, dan meneruskan WirePacket (nonce, ciphertext,
auth tag, signature publik). Modul ini tidak mengimpor `app.client_nodes` dan tidak
pernah memiliki akses ke plaintext maupun kunci privat pengguna.
"""

from typing import Any, Optional
from fastapi import WebSocket

from app.models.schemas import WirePacket, WirePacketLog


class RelayServer:
    """Server perantara untrusted yang menyimpan log wire packet untuk panel Attacker View."""

    def __init__(self) -> None:
        self.wire_logs: list[WirePacketLog] = []
        self._packet_store: dict[str, WirePacket] = {}
        self._connections: list[WebSocket] = []

    def record_wire_packet(
        self,
        packet: WirePacket,
        delivery_status: str,
        tamper_detail: Optional[str] = None,
        replay_of_packet_id: Optional[str] = None,
        mitm_intercepted_preview: Optional[str] = None,
    ) -> WirePacketLog:
        """Mencatat paket mentah yang melintas di jalur jaringan untuk ditampilkan di sniffer."""
        self._packet_store[packet.packet_id] = packet.model_copy(deep=True)
        log_entry = WirePacketLog(
            packet=packet,
            delivery_status=delivery_status,  # type: ignore[arg-type]
            tamper_detail=tamper_detail,
            replay_of_packet_id=replay_of_packet_id,
            mitm_intercepted_preview=mitm_intercepted_preview,
        )
        self.wire_logs.append(log_entry)
        return log_entry

    def get_packet(self, packet_id: str) -> Optional[WirePacket]:
        """Mengambil salinan WirePacket lama dari log jaringan untuk simulasi Replay Attack."""
        stored = self._packet_store.get(packet_id)
        return stored.model_copy(deep=True) if stored is not None else None

    def reset(self) -> None:
        """Mengosongkan riwayat paket di server relay saat sesi di-reset."""
        self.wire_logs.clear()
        self._packet_store.clear()

    async def connect(self, websocket: WebSocket) -> None:
        """Menerima koneksi WebSocket baru dari panel frontend."""
        await websocket.accept()
        self._connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        """Menghapus koneksi WebSocket yang sudah terputus."""
        if websocket in self._connections:
            self._connections.remove(websocket)

    async def broadcast_event(self, event_type: str, payload: dict[str, Any]) -> None:
        """Mengirim pembaruan live packet atau state ke seluruh klien WebSocket yang terhubung."""
        if not self._connections:
            return
        message = {"event": event_type, "payload": payload}
        stale: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(ws)
