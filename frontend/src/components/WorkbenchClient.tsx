"use client";

import { useCallback, useEffect, useState } from "react";
import {
  fetchWorkspaceState,
  getWebSocketUrl,
  initSession,
  replayPacket,
  resetWorkspace,
  sendMessage,
  updateAttackerConfig,
} from "@/lib/api";
import type {
  AttackerConfigResponse,
  ClientMessageRecord,
  SessionInitResponse,
  WirePacketLog,
} from "@/lib/types";
import { ClientPanel } from "./ClientPanel";
import { HandshakeModal } from "./HandshakeModal";
import { ShieldAlertIcon, ShieldCheckIcon } from "./Icons";
import { RelayAttackerPanel } from "./RelayAttackerPanel";

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = reader.result;
      if (typeof result !== "string") {
        reject(new Error("Gagal membaca konten file."));
        return;
      }
      const commaIdx = result.indexOf(",");
      resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
    };
    reader.onerror = () => reject(new Error("Gagal membaca file lokal."));
    reader.readAsDataURL(file);
  });
}

export function WorkbenchClient() {
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [initializing, setInitializing] = useState(false);

  const [ecdsaEnabled, setEcdsaEnabled] = useState(true);
  const [mitmAttack, setMitmAttack] = useState(false);

  const [session, setSession] = useState<SessionInitResponse | null>(null);
  const [aliceMessages, setAliceMessages] = useState<ClientMessageRecord[]>([]);
  const [bobMessages, setBobMessages] = useState<ClientMessageRecord[]>([]);
  const [relayLogs, setRelayLogs] = useState<WirePacketLog[]>([]);
  const [attackerConfig, setAttackerConfig] = useState<AttackerConfigResponse>({
    mitm_active: false,
    tamper_next_packet: false,
    mitm_compromised: false,
  });

  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [mobileTab, setMobileTab] = useState<"alice" | "relay" | "bob">("alice");

  const loadState = useCallback(async () => {
    try {
      setLoadError(null);
      const data = await fetchWorkspaceState();
      setSession(data.session);
      setAliceMessages(data.alice_messages);
      setBobMessages(data.bob_messages);
      setRelayLogs(data.relay_logs);
      setAttackerConfig(data.attacker_config);
      setEcdsaEnabled(data.session.ecdsa_enabled);
      setMitmAttack(data.attacker_config.mitm_active);
    } catch (err) {
      setLoadError(
        err instanceof Error
          ? `Tidak dapat terhubung ke backend FastAPI: ${err.message}`
          : "Gagal memuat state workspace."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadState();
  }, [loadState]);

  // Sambungkan WebSocket untuk live packet feed di panel tengah
  useEffect(() => {
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(getWebSocketUrl());
      ws.onmessage = (event) => {
        try {
          const parsed = JSON.parse(event.data as string) as {
            event: string;
            payload: Record<string, unknown>;
          };
          if (parsed.event === "attacker_config") {
            setAttackerConfig(
              parsed.payload as unknown as AttackerConfigResponse
            );
          } else if (parsed.event === "session_reset") {
            void loadState();
          }
        } catch {
          // ignore malformed ws message
        }
      };
    } catch {
      // REST updates remain functional without WebSocket
    }

    return () => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.close();
      }
    };
  }, [loadState]);

  async function handleInitSession() {
    try {
      setLoadError(null);
      setInitializing(true);
      const res = await initSession(ecdsaEnabled, mitmAttack);
      setSession(res);
      await loadState();
    } catch (err) {
      setLoadError(
        err instanceof Error ? err.message : "Gagal menjalankan handshake."
      );
    } finally {
      setInitializing(false);
    }
  }

  async function handleReset() {
    try {
      setLoadError(null);
      const state = await resetWorkspace();
      setSession(state.session);
      setAliceMessages(state.alice_messages);
      setBobMessages(state.bob_messages);
      setRelayLogs(state.relay_logs);
      setAttackerConfig(state.attacker_config);
      setEcdsaEnabled(true);
      setMitmAttack(false);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Gagal mereset sesi.");
    }
  }

  async function handleSendText(sender: "alice" | "bob", text: string) {
    await sendMessage({
      sender,
      message_type: "text",
      plaintext: text,
    });
    await loadState();
  }

  async function handleSendFile(
    sender: "alice" | "bob",
    file: File,
    caption: string
  ) {
    const b64 = await fileToBase64(file);
    await sendMessage({
      sender,
      message_type: "file",
      plaintext: caption || undefined,
      filename: file.name,
      mime_type: file.type || "application/octet-stream",
      file_base64: b64,
    });
    await loadState();
  }

  async function handleToggleTamper(nextVal: boolean) {
    const updated = await updateAttackerConfig({ tamper_next_packet: nextVal });
    setAttackerConfig(updated);
  }

  async function handleReplayPacket(packetId: string) {
    await replayPacket(packetId);
    await loadState();
  }

  const sessionActive =
    session?.status === "ESTABLISHED" ||
    session?.status === "ESTABLISHED_MITM_COMPROMISED";

  // Metrik nyata untuk telemetry footer strip di bawah workbench
  const deliveredCount = relayLogs.filter(
    (entry) =>
      entry.delivery_status === "DELIVERED" ||
      entry.delivery_status === "MITM_INTERCEPTED"
  ).length;
  const tamperCount = relayLogs.filter(
    (entry) => entry.delivery_status === "REJECTED_TAMPERED"
  ).length;
  const replayCount = relayLogs.filter(
    (entry) => entry.delivery_status === "REJECTED_REPLAY_DETECTED"
  ).length;
  const mitmBlockedCount = session?.status === "ABORTED_MITM_DETECTED" ? 1 : 0;
  const totalBlockedCount = tamperCount + replayCount + mitmBlockedCount;

  return (
    <main className="max-w-[1440px] w-full mx-auto px-4 sm:px-6 py-6 sm:py-8 space-y-6">
      {/* Asymmetric Editorial Lead & Protocol Controls */}
      <section
        aria-label="Ringkasan protokol dan kontrol sesi handshake ECC"
        className="cg-reveal grid grid-cols-1 lg:grid-cols-12 gap-6 items-end pb-2"
      >
        <div className="lg:col-span-7 space-y-3">
          <div className="flex items-center gap-3 text-xs font-mono-code text-[var(--text-secondary)] tracking-wider">
            <span>01 · AUTHENTICATED KEY EXCHANGE · NIST P-256</span>
            <span className="hidden sm:block h-px flex-1 bg-[var(--border-subtle)]" />
          </div>

          <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-[var(--text-primary)] leading-[1.12]">
            CurveGuard E2EE{" "}
            <span className="font-editorial-italic font-normal text-[var(--accent-text)]">
              Workbench
            </span>
          </h1>

          <p className="text-sm sm:text-base text-[var(--text-secondary)] max-w-2xl leading-relaxed">
            Simulasi pertukaran kunci ECDH + ECDSA, derivasi HKDF-SHA256, dan enkripsi AES-256-GCM dengan batas Zero-Knowledge antara klien dan relay.
          </p>

          <ul className="flex flex-wrap items-center gap-x-5 gap-y-2 pt-1 text-xs text-[var(--text-secondary)]">
            <li className="inline-flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[var(--trust-ink)]" aria-hidden="true" />
              <span>Zona 1: Node Alice &amp; Bob Terisolasi</span>
            </li>
            <li className="inline-flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[var(--accent-solid)]" aria-hidden="true" />
              <span>Zona 2: Untrusted Relay &amp; Mallory</span>
            </li>
            <li className="inline-flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[var(--text-primary)]" aria-hidden="true" />
              <span>Enkripsi AES-256-GCM + Anti-Replay</span>
            </li>
          </ul>
        </div>

        {/* Mechanical Switch Deck & Action Buttons */}
        <div className="lg:col-span-5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <button
              type="button"
              role="switch"
              aria-checked={ecdsaEnabled}
              onClick={() => setEcdsaEnabled((prev) => !prev)}
              className={`cg-btn min-h-[44px] px-3 rounded-lg border text-xs font-semibold flex items-center justify-between gap-2.5 ${
                ecdsaEnabled
                  ? "bg-[var(--trust-bg)] text-[var(--trust-tint-ink)] border-[var(--trust-border)]"
                  : "bg-[var(--warn-bg)] text-[var(--warn-ink)] border-[var(--warn-border)]"
              }`}
            >
              <span>ECDSA Auth: {ecdsaEnabled ? "Aktif" : "Mati (Rentan)"}</span>
              <span
                className="cg-switch-track"
                data-state={ecdsaEnabled ? "on-trust" : "off"}
                aria-hidden="true"
              >
                <span className="cg-switch-thumb" />
              </span>
            </button>

            <button
              type="button"
              role="switch"
              aria-checked={mitmAttack}
              onClick={() => setMitmAttack((prev) => !prev)}
              className={`cg-btn min-h-[44px] px-3 rounded-lg border text-xs font-semibold flex items-center justify-between gap-2.5 ${
                mitmAttack
                  ? "bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] border-[var(--danger-border)]"
                  : "bg-[var(--bg-subtle)] text-[var(--text-primary)] border-[var(--border-strong)]"
              }`}
            >
              <span>Simulasi MITM: {mitmAttack ? "Aktif" : "Mati"}</span>
              <span
                className="cg-switch-track"
                data-state={mitmAttack ? "on-accent" : "off"}
                aria-hidden="true"
              >
                <span className="cg-switch-thumb" />
              </span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleInitSession}
              disabled={initializing || loading}
              className="cg-btn flex-1 min-w-[160px] min-h-[44px] px-4 rounded-lg bg-[var(--cta-solid)] hover:bg-[var(--cta-hover)] text-[var(--cta-ink)] text-sm font-semibold disabled:opacity-50"
            >
              {initializing ? "Memproses Handshake..." : "Initialize Session"}
            </button>

            <button
              type="button"
              onClick={() => setInspectorOpen(true)}
              disabled={!session}
              className="cg-btn min-h-[44px] px-3.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] text-sm font-medium text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] disabled:opacity-50"
            >
              Inspect ECC
            </button>

            <button
              type="button"
              onClick={handleReset}
              disabled={loading}
              className="cg-btn min-h-[44px] px-3.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-sm font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)]"
            >
              Reset
            </button>
          </div>
        </div>
      </section>

      {/* Framed Architectural Workbench Shell */}
      <section
        aria-label="Instrumen simulasi E2EE 3-kolom"
        className="cg-reveal cg-delay-1 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] overflow-hidden"
      >
        {/* Top Session Status Strip */}
        <div className="px-4 sm:px-5 py-3 border-b border-[var(--border-subtle)] bg-[var(--bg-subtle)]">
          {loading ? (
            <div className="text-xs text-[var(--text-secondary)] py-1">
              Memuat state kriptografi dari backend Python...
            </div>
          ) : loadError ? (
            <div
              role="alert"
              className="cg-status-enter p-2.5 rounded-md border border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] text-xs flex flex-wrap items-center justify-between gap-2"
            >
              <span>{loadError}</span>
              <button
                type="button"
                onClick={() => void loadState()}
                className="cg-btn px-3 py-1.5 rounded border border-[var(--danger-border)] bg-[var(--bg-surface)] text-[var(--danger-ink)] font-semibold"
              >
                Coba Lagi
              </button>
            </div>
          ) : session ? (
            <div
              key={`${session.status}-${session.alice.fingerprint ?? "none"}`}
              role="status"
              className={`cg-status-enter px-3 py-2 rounded-md border text-xs flex flex-wrap items-center justify-between gap-2 ${
                session.status === "ABORTED_MITM_DETECTED"
                  ? "border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-tint-ink)]"
                  : session.status === "ESTABLISHED_MITM_COMPROMISED"
                  ? "border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-ink)]"
                  : session.status === "ESTABLISHED"
                  ? "border-[var(--trust-border)] bg-[var(--trust-bg)] text-[var(--trust-tint-ink)]"
                  : "border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]"
              }`}
            >
              <div className="flex items-center gap-2 font-medium">
                {session.status === "ESTABLISHED" ? (
                  <ShieldCheckIcon className="w-4 h-4 shrink-0" />
                ) : (
                  <ShieldAlertIcon className="w-4 h-4 shrink-0" />
                )}
                <span>
                  {session.status === "IDLE" &&
                    "Siap memulai sesi. Atur toggle ECDSA dan MITM lalu tekan Initialize Session."}
                  {session.status === "ESTABLISHED" &&
                    `Sesi E2EE Terautentikasi Aktif. Fingerprint Alice dan Bob identik (${session.alice.fingerprint}).`}
                  {session.status === "ESTABLISHED_MITM_COMPROMISED" &&
                    `Peringatan: Sesi berjalan tanpa ECDSA dan berhasil disusupi Mallory (Alice FP: ${session.alice.fingerprint}, Bob FP: ${session.bob.fingerprint}).`}
                  {session.status === "ABORTED_MITM_DETECTED" &&
                    (session.error_detail ??
                      "Handshake dibatalkan karena verifikasi tanda tangan ECDSA mendeteksi serangan MITM.")}
                </span>
              </div>

              {session.steps.length > 0 ? (
                <button
                  type="button"
                  onClick={() => setInspectorOpen(true)}
                  className="cg-btn underline font-semibold shrink-0"
                >
                  Lihat Trace &amp; Koordinat (x, y)
                </button>
              ) : null}
            </div>
          ) : null}
        </div>

        {/* Tab Switcher Mobile (< lg) */}
        <div className="p-3 border-b border-[var(--border-subtle)] bg-[var(--bg-canvas)] lg:hidden">
          <div
            role="tablist"
            aria-label="Pilih panel simulasi"
            className="grid grid-cols-3 gap-1.5 p-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)]"
          >
            {(
              [
                { id: "alice", label: "Alice" },
                { id: "relay", label: `Relay (${relayLogs.length})` },
                { id: "bob", label: "Bob" },
              ] as const
            ).map((tab) => {
              const active = mobileTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setMobileTab(tab.id)}
                  className={`cg-btn min-h-[44px] px-2 rounded-md text-xs font-semibold ${
                    active
                      ? "bg-[var(--cta-solid)] text-[var(--cta-ink)]"
                      : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Workspace Split-Screen 3 Kolom */}
        <div className="p-3 sm:p-4 bg-[var(--bg-canvas)] grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
          <div
            className={`cg-reveal cg-delay-1 lg:col-span-4 ${
              mobileTab === "alice" ? "block" : "hidden lg:block"
            }`}
          >
            <ClientPanel
              nodeId="alice"
              zoneTag="01 · CLIENT NODE A"
              displayName="Alice"
              roleLabel="Perangkat Pengirim / Penerima Lokal"
              snapshot={session?.alice ?? null}
              messages={aliceMessages}
              sessionActive={sessionActive}
              mitmCompromised={Boolean(session?.mitm_compromised)}
              onSendText={handleSendText}
              onSendFile={handleSendFile}
            />
          </div>

          <div
            className={`cg-reveal cg-delay-2 lg:col-span-4 ${
              mobileTab === "relay" ? "block" : "hidden lg:block"
            }`}
          >
            <RelayAttackerPanel
              logs={relayLogs}
              attackerConfig={attackerConfig}
              sessionActive={sessionActive}
              onToggleTamper={handleToggleTamper}
              onReplayPacket={handleReplayPacket}
            />
          </div>

          <div
            className={`cg-reveal cg-delay-3 lg:col-span-4 ${
              mobileTab === "bob" ? "block" : "hidden lg:block"
            }`}
          >
            <ClientPanel
              nodeId="bob"
              zoneTag="03 · CLIENT NODE B"
              displayName="Bob"
              roleLabel="Perangkat Pengirim / Penerima Lokal"
              snapshot={session?.bob ?? null}
              messages={bobMessages}
              sessionActive={sessionActive}
              mitmCompromised={Boolean(session?.mitm_compromised)}
              onSendText={handleSendText}
              onSendFile={handleSendFile}
            />
          </div>
        </div>

        {/* Bottom 3-Column Live Telemetry Strip (hanya angka nyata sesi berjalan) */}
        <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-[var(--border-subtle)] border-t border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs">
          <div className="px-4 py-3 flex flex-col gap-0.5">
            <span className="font-mono-code text-[11px] text-[var(--text-secondary)]">
              PAKET TERKIRIM
            </span>
            <span className="font-semibold text-[var(--text-primary)]">
              {deliveredCount} paket · 0 plaintext di relay
            </span>
          </div>
          <div className="px-4 py-3 flex flex-col gap-0.5">
            <span className="font-mono-code text-[11px] text-[var(--text-secondary)]">
              SERANGAN DITOLAK
            </span>
            <span className="font-semibold text-[var(--text-primary)]">
              {totalBlockedCount} terblokir ({tamperCount} tamper, {replayCount} replay, {mitmBlockedCount} MITM)
            </span>
          </div>
          <div className="px-4 py-3 flex flex-col gap-0.5">
            <span className="font-mono-code text-[11px] text-[var(--text-secondary)]">
              KUNCI SESI
            </span>
            <span className="font-semibold font-mono-code text-[var(--text-primary)]">
              {sessionActive
                ? `AES-256-GCM · ${session?.alice.fingerprint ?? "-"}`
                : "Menunggu handshake"}
            </span>
          </div>
        </div>
      </section>

      {session ? (
        <HandshakeModal
          open={inspectorOpen}
          session={session}
          onClose={() => setInspectorOpen(false)}
        />
      ) : null}
    </main>
  );
}
