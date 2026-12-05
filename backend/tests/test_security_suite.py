"""
Suite pengujian otomatis untuk memverifikasi seluruh matriks TC-01 hingga TC-06
serta batas isolasi Zero-Knowledge antara Zona 1 (client_nodes) dan Zona 2 (relay_server).
"""

import ast
import base64
import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


# ==============================================================================
# 0. VERIFIKASI BATAS ISOLASI ZERO-KNOWLEDGE (STATIC AST CHECK)
# ==============================================================================

def test_zero_knowledge_boundary_imports() -> None:
    """Memastikan modul relay_server tidak pernah mengimpor modul client_nodes."""
    relay_dir = Path(__file__).resolve().parents[1] / "app" / "relay_server"
    for py_file in relay_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "client_nodes" not in alias.name
            elif isinstance(node, ast.ImportFrom):
                module_name = node.module or ""
                assert "client_nodes" not in module_name


# ==============================================================================
# TC-01: HANDSHAKE NORMAL DENGAN ECDSA AKTIF
# ==============================================================================

def test_tc01_normal_handshake_with_ecdsa() -> None:
    """Kedua pihak memverifikasi ECDSA valid dan menghasilkan fingerprint identik."""
    res = client.post("/api/session/init", json={"ecdsa_enabled": True, "mitm_attack": False})
    assert res.status_code == 200
    data = res.json()

    assert data["status"] == "ESTABLISHED"
    assert data["mitm_compromised"] is False
    assert data["alice"]["session_established"] is True
    assert data["bob"]["session_established"] is True
    assert data["alice"]["fingerprint"] is not None
    assert data["alice"]["fingerprint"] == data["bob"]["fingerprint"]
    assert data["alice"]["raw_shared_secret_hex"] == data["bob"]["raw_shared_secret_hex"]
    assert data["alice"]["session_key_hex"] == data["bob"]["session_key_hex"]


# ==============================================================================
# TC-02: KIRIM PESAN TEKS & FILE PDF 1 MB (CONFIDENTIALITY + SHA-256 INTEGRITY)
# ==============================================================================

def test_tc02_encrypted_text_and_pdf_file_transfer() -> None:
    """Penerima membaca plaintext & mengunduh file 1 MB dengan SHA-256 identik."""
    client.post("/api/session/init", json={"ecdsa_enabled": True, "mitm_attack": False})

    # Uji pesan teks
    secret_text = "Rahasia ECC CurveGuard 2026"
    msg_res = client.post(
        "/api/messages/send",
        json={"sender": "alice", "message_type": "text", "plaintext": secret_text},
    )
    assert msg_res.status_code == 200
    msg_data = msg_res.json()
    assert msg_data["delivery_status"] == "DECRYPTED_OK"
    assert msg_data["receiver_record"]["text"] == secret_text

    # Pastikan panel relay/wire tidak memuat plaintext
    wire_json_str = str(msg_data["wire_log"]["packet"])
    assert secret_text not in wire_json_str

    # Uji file PDF sintetis 1 MB
    pdf_bytes = b"%PDF-1.4\n" + (b"CurveGuard-PDF-Block-" * 50000)
    expected_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
    pdf_b64 = base64.b64encode(pdf_bytes).decode("ascii")

    file_res = client.post(
        "/api/messages/send",
        json={
            "sender": "alice",
            "message_type": "file",
            "filename": "dokumen_uji.pdf",
            "mime_type": "application/pdf",
            "file_base64": pdf_b64,
        },
    )
    assert file_res.status_code == 200
    file_data = file_res.json()
    assert file_data["delivery_status"] == "DECRYPTED_OK"
    rec = file_data["receiver_record"]
    assert rec["checksum_match"] is True
    assert rec["original_sha256"] == expected_sha256
    assert rec["decrypted_sha256"] == expected_sha256

    # Unduh ulang dari endpoint node Bob dan verifikasi byte-for-byte
    dl = client.get(f"/api/files/bob/{rec['message_id']}")
    assert dl.status_code == 200
    assert dl.content == pdf_bytes


# ==============================================================================
# TC-03: SIMULASI MITM (TANPA ECDSA VS DENGAN ECDSA)
# ==============================================================================

def test_tc03_mitm_comparison_with_and_without_ecdsa() -> None:
    """Tanpa ECDSA: Mallory menyadap. Dengan ECDSA: Handshake diblokir otomatis."""
    # Mode 1: Tanpa ECDSA -> rentan MITM
    res_vuln = client.post("/api/session/init", json={"ecdsa_enabled": False, "mitm_attack": True})
    assert res_vuln.status_code == 200
    vuln_data = res_vuln.json()
    assert vuln_data["status"] == "ESTABLISHED_MITM_COMPROMISED"
    assert vuln_data["mitm_compromised"] is True
    assert vuln_data["alice"]["fingerprint"] != vuln_data["bob"]["fingerprint"]

    send_vuln = client.post(
        "/api/messages/send",
        json={"sender": "alice", "message_type": "text", "plaintext": "Pesan rahasia disadap"},
    )
    assert send_vuln.status_code == 200
    assert send_vuln.json()["wire_log"]["delivery_status"] == "MITM_INTERCEPTED"
    assert "Pesan rahasia disadap" in send_vuln.json()["wire_log"]["mitm_intercepted_preview"]

    # Mode 2: Dengan ECDSA -> serangan MITM diblokir
    res_prot = client.post("/api/session/init", json={"ecdsa_enabled": True, "mitm_attack": True})
    assert res_prot.status_code == 200
    prot_data = res_prot.json()
    assert prot_data["status"] == "ABORTED_MITM_DETECTED"
    assert prot_data["mitm_compromised"] is False
    assert prot_data["alice"]["session_established"] is False
    assert prot_data["bob"]["session_established"] is False


# ==============================================================================
# TC-04: SIMULASI BIT-FLIPPING TAMPERING (AES-256-GCM INVALIDTAG)
# ==============================================================================

def test_tc04_bit_flipping_tampering_rejected() -> None:
    """Mengubah 1 byte ciphertext menyebabkan dekripsi AES-GCM gagal (InvalidTag)."""
    client.post("/api/session/init", json={"ecdsa_enabled": True, "mitm_attack": False})
    client.post("/api/attacker/config", json={"tamper_next_packet": True})

    res = client.post(
        "/api/messages/send",
        json={"sender": "alice", "message_type": "text", "plaintext": "Transfer Rp 1.000.000"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["delivery_status"] == "REJECTED_TAMPERED"
    assert data["wire_log"]["delivery_status"] == "REJECTED_TAMPERED"
    assert data["wire_log"]["tamper_detail"] is not None
    assert "InvalidTag" in (data["error_detail"] or "")


# ==============================================================================
# TC-05: SIMULASI REPLAY ATTACK (ANTI-REPLAY SEQ_ID & NONCE)
# ==============================================================================

def test_tc05_replay_attack_rejected() -> None:
    """Mengirim ulang paket valid yang sudah pernah diproses wajib ditolak penerima."""
    client.post("/api/session/init", json={"ecdsa_enabled": True, "mitm_attack": False})
    send_res = client.post(
        "/api/messages/send",
        json={"sender": "alice", "message_type": "text", "plaintext": "Otorisasi sekali pakai"},
    )
    assert send_res.status_code == 200
    original_packet_id = send_res.json()["packet_id"]

    replay_res = client.post(f"/api/attacker/replay/{original_packet_id}")
    assert replay_res.status_code == 200
    replay_data = replay_res.json()
    assert replay_data["delivery_status"] == "REJECTED_REPLAY_DETECTED"
    assert replay_data["wire_log"]["delivery_status"] == "REJECTED_REPLAY_DETECTED"
    assert "seq_id" in replay_data["reason"]


# ==============================================================================
# TC-06: BENCHMARK KUANTITATIF ECC P-256 VS RSA-2048 & RSA-3072
# ==============================================================================

def test_tc06_benchmark_ecc_vs_rsa() -> None:
    """Benchmark mengukur keygen, sign, verify, dan ukuran kunci ECC P-256 vs RSA."""
    res = client.post("/api/benchmark/run", json={"iterations": 5})
    assert res.status_code == 200
    data = res.json()
    assert data["iterations"] == 5
    assert len(data["results"]) == 3

    p256 = data["results"][0]
    rsa3072 = data["results"][2]
    assert p256["algorithm"] == "ECC P-256 (secp256r1)"
    assert rsa3072["algorithm"] == "RSA-3072"
    assert p256["keygen_avg_ms"] < rsa3072["keygen_avg_ms"]
    assert p256["public_key_der_bytes"] < rsa3072["public_key_der_bytes"]
    assert p256["signature_bytes"] < rsa3072["signature_bytes"]
