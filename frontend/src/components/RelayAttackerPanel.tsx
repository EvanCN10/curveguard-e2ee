"use client";

import { useState } from "react";
import type { AttackerConfigResponse, WirePacketLog } from "@/lib/types";
import { ReplayIcon, ShieldAlertIcon, ShieldCheckIcon } from "./Icons";

interface RelayAttackerPanelProps {
  logs: WirePacketLog[];
  attackerConfig: AttackerConfigResponse;
  sessionActive: boolean;
  onToggleTamper: (nextValue: boolean) => Promise<void>;
  onReplayPacket: (packetId: string) => Promise<void>;
}

export function RelayAttackerPanel({
  logs,
  attackerConfig,
  sessionActive,
  onToggleTamper,
  onReplayPacket,
}: RelayAttackerPanelProps) {
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  async function handleTamperToggle() {
    try {
      setActionError(null);
      setBusyAction("tamper");
      await onToggleTamper(!attackerConfig.tamper_next_packet);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Gagal mengubah mode tamper.");
    } finally {
      setBusyAction(null);
    }
  }

  async function handleReplay(packetId: string) {
    try {
      setActionError(null);
      setBusyAction(packetId);
      await onReplayPacket(packetId);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Gagal menjalankan replay.");
    } finally {
      setBusyAction(null);
    }
  }

  return (
    <section
      aria-label="Panel Untrusted Relay Server dan Attacker View"
      className="cg-panel-card flex flex-col rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] overflow-hidden min-h-[540px] lg:h-[660px]"
    >
      {/* Header Zona 2: Zero-Knowledge Boundary */}
      <div className="p-4 border-b border-[var(--border-subtle)] bg-[var(--bg-subtle)] space-y-3">
        <div className="flex items-center justify-between gap-2">
          <span className="font-mono-code text-[11px] font-medium tracking-wide text-[var(--text-secondary)]">
            02 · UNTRUSTED RELAY &amp; MALLORY
          </span>
          <span
            className={`px-2 py-0.5 rounded text-xs font-mono-code font-semibold border shrink-0 ${
              attackerConfig.mitm_compromised
                ? "bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] border-[var(--danger-border)]"
                : "bg-[var(--bg-surface)] text-[var(--text-primary)] border-[var(--border-strong)]"
            }`}
          >
            {logs.length} paket
          </span>
        </div>

        <div>
          <h2 className="text-base font-semibold text-[var(--text-primary)]">
            Untrusted Relay &amp; Attacker View
          </h2>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5">
            Batas Zero-Knowledge: server hanya melihat wire payload terenkripsi, tanpa kunci privat.
          </p>
        </div>

        {/* Kontrol Serangan Aktif */}
        <div className="flex flex-wrap items-center gap-2 pt-0.5">
          <button
            type="button"
            onClick={handleTamperToggle}
            disabled={!sessionActive || busyAction === "tamper"}
            aria-pressed={attackerConfig.tamper_next_packet}
            className={`cg-btn w-full min-h-[44px] px-3 rounded-md text-xs font-semibold border inline-flex items-center justify-center gap-1.5 disabled:opacity-50 ${
              attackerConfig.tamper_next_packet
                ? "bg-[var(--accent-solid)] text-white border-[var(--accent-solid)]"
                : "bg-[var(--bg-surface)] text-[var(--text-primary)] border-[var(--border-strong)] hover:bg-[var(--bg-canvas)]"
            }`}
          >
            <ShieldAlertIcon className="w-4 h-4 shrink-0" />
            <span>
              {attackerConfig.tamper_next_packet
                ? "Bit-Flip Aktif untuk Paket Berikutnya"
                : "Tamper Next Packet (Bit-Flip 1 Byte)"}
            </span>
          </button>
        </div>

        {attackerConfig.mitm_compromised ? (
          <div
            role="status"
            className="cg-status-enter p-2.5 rounded border border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] text-xs"
          >
            <strong>Sesi Disusupi Mallory (Tanpa ECDSA):</strong> Mallory memegang kunci sesi terpisah dengan Alice dan Bob sehingga dapat membaca plaintext sebelum meneruskan paket.
          </div>
        ) : null}

        {actionError ? (
          <p
            role="alert"
            className="cg-item-enter p-2 rounded border border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] text-xs"
          >
            {actionError}
          </p>
        ) : null}
      </div>

      {/* Live Wire Packet Sniffer */}
      <div className="flex-1 overflow-y-auto p-3.5 space-y-3 bg-[var(--bg-canvas)]">
        {logs.length === 0 ? (
          <div className="h-full min-h-[240px] flex flex-col items-center justify-center text-center px-4">
            <span className="w-10 h-10 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-surface)] flex items-center justify-center text-[var(--text-secondary)] mb-2.5">
              <ShieldCheckIcon className="w-5 h-5" />
            </span>
            <p className="text-sm font-medium text-[var(--text-primary)]">
              Sniffer jaringan masih kosong
            </p>
            <p className="text-xs text-[var(--text-secondary)] mt-1 max-w-[270px]">
              Setiap pesan atau file yang dikirim antara Alice dan Bob akan tampil di sini dalam format JSON mentah (nonce, ciphertext, dan auth tag).
            </p>
          </div>
        ) : (
          [...logs].reverse().map((entry) => {
            const p = entry.packet;
            const isExpanded = expandedId === p.packet_id;

            let badgeClass =
              "bg-[var(--trust-bg)] text-[var(--trust-tint-ink)] border-[var(--trust-border)]";
            let statusText = "TERKIRIM (TERENKRIPSI)";
            if (entry.delivery_status === "REJECTED_TAMPERED") {
              badgeClass =
                "bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] border-[var(--danger-border)]";
              statusText = "DITOLAK: INVALID TAG";
            } else if (entry.delivery_status === "REJECTED_REPLAY_DETECTED") {
              badgeClass =
                "bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] border-[var(--danger-border)]";
              statusText = "DITOLAK: REPLAY";
            } else if (entry.delivery_status === "MITM_INTERCEPTED") {
              badgeClass =
                "bg-[var(--accent-tint)] text-[var(--accent-tint-ink)] border-[var(--accent-border)]";
              statusText = "DISADAP MITM";
            }

            return (
              <article
                key={p.packet_id}
                className="cg-item-enter rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] p-3 space-y-2 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono-code font-semibold text-[var(--text-primary)]">
                      {p.sender.toUpperCase()} -&gt; {p.recipient.toUpperCase()}
                    </span>
                    <span className="font-mono-code text-[var(--text-secondary)]">
                      seq #{p.seq_id} · {p.message_type}
                    </span>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded border font-mono-code text-[11px] font-semibold ${badgeClass}`}
                  >
                    {statusText}
                  </span>
                </div>

                {entry.mitm_intercepted_preview ? (
                  <div className="p-2 rounded border border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] font-medium">
                    {entry.mitm_intercepted_preview}
                  </div>
                ) : null}

                {entry.tamper_detail ? (
                  <div className="p-2 rounded border border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-ink)]">
                    {entry.tamper_detail}
                  </div>
                ) : null}

                {entry.replay_of_packet_id ? (
                  <div className="text-[11px] text-[var(--text-secondary)]">
                    Paket duplikat dari:{" "}
                    <code className="font-mono-code">{entry.replay_of_packet_id}</code>
                  </div>
                ) : null}

                {/* Ringkasan Wire Payload (Zero Plaintext) */}
                <div className="rounded bg-[var(--bg-subtle)] p-2.5 font-mono-code text-[11px] space-y-1 break-all">
                  <div>
                    <span className="text-[var(--text-secondary)]">nonce_hex: </span>
                    <span className="text-[var(--text-primary)]">{p.nonce_hex}</span>
                  </div>
                  <div>
                    <span className="text-[var(--text-secondary)]">ciphertext_b64: </span>
                    <span className="text-[var(--text-primary)]">
                      {p.ciphertext_b64.length > 72
                        ? `${p.ciphertext_b64.slice(0, 72)}... (${p.payload_bytes_len} B)`
                        : p.ciphertext_b64}
                    </span>
                  </div>
                  <div>
                    <span className="text-[var(--text-secondary)]">auth_tag_hex: </span>
                    <span className="text-[var(--text-primary)]">{p.auth_tag_hex}</span>
                  </div>
                </div>

                {isExpanded ? (
                  <pre className="cg-item-enter rounded bg-[var(--bg-canvas)] border border-[var(--border-subtle)] p-2.5 font-mono-code text-[11px] overflow-x-auto text-[var(--text-primary)]">
                    {JSON.stringify(p, null, 2)}
                  </pre>
                ) : null}

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => setExpandedId(isExpanded ? null : p.packet_id)}
                    className="cg-btn min-h-[36px] px-2.5 rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)] font-medium"
                  >
                    {isExpanded ? "Sembunyikan JSON" : "Lihat Wire JSON"}
                  </button>

                  {!entry.replay_of_packet_id &&
                  entry.delivery_status !== "REJECTED_TAMPERED" ? (
                    <button
                      type="button"
                      onClick={() => handleReplay(p.packet_id)}
                      disabled={!sessionActive || busyAction === p.packet_id}
                      className="cg-btn min-h-[36px] px-3 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] font-semibold inline-flex items-center gap-1.5 disabled:opacity-50"
                    >
                      <ReplayIcon className="w-3.5 h-3.5" />
                      <span>
                        {busyAction === p.packet_id ? "Mengirim ulang..." : "Replay Packet"}
                      </span>
                    </button>
                  ) : null}
                </div>
              </article>
            );
          })
        )}
      </div>
    </section>
  );
}
