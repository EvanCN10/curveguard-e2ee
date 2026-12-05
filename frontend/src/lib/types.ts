export interface PointCoordinates {
  curve: string;
  key_bits: number;
  x_hex: string;
  y_hex: string;
  public_key_pem: string;
  uncompressed_hex: string;
}

export interface HandshakeStep {
  step_number: number;
  actor: string;
  title: string;
  detail: string;
  status: "ok" | "warning" | "error";
}

export interface NodeSessionSnapshot {
  node_id: "alice" | "bob";
  identity_short_id: string;
  identity_coords: PointCoordinates;
  ephemeral_coords: PointCoordinates | null;
  signature_hex: string | null;
  fingerprint: string | null;
  raw_shared_secret_hex: string | null;
  hkdf_salt_hex: string | null;
  session_key_hex: string | null;
  session_established: boolean;
}

export interface SessionInitResponse {
  status:
    | "IDLE"
    | "ESTABLISHED"
    | "ESTABLISHED_MITM_COMPROMISED"
    | "ABORTED_MITM_DETECTED";
  ecdsa_enabled: boolean;
  mitm_attack: boolean;
  mitm_compromised: boolean;
  steps: HandshakeStep[];
  alice: NodeSessionSnapshot;
  bob: NodeSessionSnapshot;
  mallory_coords: PointCoordinates | null;
  mallory_alice_fingerprint: string | null;
  mallory_bob_fingerprint: string | null;
  error_detail: string | null;
}

export interface WirePacket {
  packet_id: string;
  timestamp: string;
  sender: "alice" | "bob";
  recipient: "alice" | "bob";
  seq_id: number;
  message_type: "text" | "file";
  nonce_hex: string;
  ciphertext_b64: string;
  auth_tag_hex: string;
  aad_text: string;
  payload_bytes_len: number;
  sender_ecdsa_sig_hex: string | null;
}

export interface WirePacketLog {
  packet: WirePacket;
  delivery_status:
    | "DELIVERED"
    | "REJECTED_TAMPERED"
    | "REJECTED_REPLAY_DETECTED"
    | "MITM_INTERCEPTED";
  tamper_detail: string | null;
  replay_of_packet_id: string | null;
  mitm_intercepted_preview: string | null;
}

export interface ClientMessageRecord {
  message_id: string;
  packet_id: string;
  timestamp: string;
  sender: "alice" | "bob";
  recipient: "alice" | "bob";
  direction: "sent" | "received";
  seq_id: number;
  message_type: "text" | "file";
  text: string | null;
  filename: string | null;
  mime_type: string | null;
  file_size_bytes: number | null;
  original_sha256: string | null;
  decrypted_sha256: string | null;
  checksum_match: boolean | null;
  status: "OK" | "REJECTED_TAMPERED" | "REJECTED_REPLAY_DETECTED";
  error_reason: string | null;
}

export interface AttackerConfigResponse {
  mitm_active: boolean;
  tamper_next_packet: boolean;
  mitm_compromised: boolean;
}

export interface WorkspaceStateResponse {
  session: SessionInitResponse;
  alice_messages: ClientMessageRecord[];
  bob_messages: ClientMessageRecord[];
  relay_logs: WirePacketLog[];
  attacker_config: AttackerConfigResponse;
}

export interface SendMessageResponse {
  packet_id: string;
  wire_log: WirePacketLog;
  delivery_status: string;
  sender_record: ClientMessageRecord;
  receiver_record: ClientMessageRecord;
  error_detail: string | null;
}

export interface ReplayResponse {
  replayed_packet_id: string;
  original_packet_id: string;
  delivery_status: string;
  reason: string;
  wire_log: WirePacketLog;
  receiver_record: ClientMessageRecord;
}

export interface BenchmarkAlgorithmResult {
  algorithm: string;
  security_level_bits: number;
  iterations: number;
  keygen_avg_ms: number;
  sign_avg_ms: number;
  ecdh_avg_ms: number | null;
  verify_avg_ms: number;
  public_key_der_bytes: number;
  public_key_raw_bytes: number;
  signature_bytes: number;
}

export interface BenchmarkSummary {
  keygen_speedup_vs_rsa3072: number;
  sign_speedup_vs_rsa3072: number;
  pubkey_der_reduction_vs_rsa3072_pct: number;
  signature_reduction_vs_rsa3072_pct: number;
}

export interface BenchmarkResponse {
  iterations: number;
  total_elapsed_ms: number;
  results: BenchmarkAlgorithmResult[];
  summary: BenchmarkSummary;
}
