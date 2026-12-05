"use client";

import { useId, useRef, useState } from "react";
import { getFileDownloadUrl } from "@/lib/api";
import type { ClientMessageRecord, NodeSessionSnapshot } from "@/lib/types";
import {
  DownloadFileIcon,
  FileAttachIcon,
  LockKeyIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
} from "./Icons";

interface ClientPanelProps {
  nodeId: "alice" | "bob";
  zoneTag: string;
  displayName: string;
  roleLabel: string;
  snapshot: NodeSessionSnapshot | null;
  messages: ClientMessageRecord[];
  sessionActive: boolean;
  mitmCompromised: boolean;
  onSendText: (sender: "alice" | "bob", text: string) => Promise<void>;
  onSendFile: (
    sender: "alice" | "bob",
    file: File,
    caption: string
  ) => Promise<void>;
}

const MAX_FILE_SIZE = 5 * 1024 * 1024;
const ALLOWED_EXT = [".txt", ".pdf", ".png", ".jpg", ".jpeg"];

function formatBytes(bytes: number | null): string {
  if (bytes === null) return "";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString("id-ID", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "";
  }
}

export function ClientPanel({
  nodeId,
  zoneTag,
  displayName,
  roleLabel,
  snapshot,
  messages,
  sessionActive,
  mitmCompromised,
  onSendText,
  onSendFile,
}: ClientPanelProps) {
  const inputId = useId();
  const fileInputId = useId();
  const fileRef = useRef<HTMLInputElement | null>(null);

  const [text, setText] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [sending, setSending] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    setFormError(null);
    const file = e.target.files?.[0] ?? null;
    if (!file) {
      setSelectedFile(null);
      return;
    }
    const lower = file.name.toLowerCase();
    if (!ALLOWED_EXT.some((ext) => lower.endsWith(ext))) {
      setFormError("Format file harus .txt, .pdf, .png, atau .jpg.");
      setSelectedFile(null);
      e.target.value = "";
      return;
    }
    if (file.size > MAX_FILE_SIZE) {
      setFormError("Ukuran file melebihi batas 5 MB.");
      setSelectedFile(null);
      e.target.value = "";
      return;
    }
    setSelectedFile(file);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!sessionActive || sending) return;
    setFormError(null);

    if (selectedFile) {
      try {
        setSending(true);
        await onSendFile(nodeId, selectedFile, text.trim());
        setText("");
        setSelectedFile(null);
        if (fileRef.current) fileRef.current.value = "";
      } catch (err) {
        setFormError(err instanceof Error ? err.message : "Gagal mengirim file.");
      } finally {
        setSending(false);
      }
      return;
    }

    if (!text.trim()) {
      setFormError("Tulis pesan atau pilih file terlebih dahulu.");
      return;
    }

    try {
      setSending(true);
      await onSendText(nodeId, text.trim());
      setText("");
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Gagal mengirim pesan.");
    } finally {
      setSending(false);
    }
  }

  const fingerprint = snapshot?.fingerprint;

  return (
    <section
      aria-label={`Panel klien ${displayName}`}
      className="cg-panel-card flex flex-col rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] overflow-hidden min-h-[540px] lg:h-[660px]"
    >
      {/* Header Identitas Client Node */}
      <div className="p-4 border-b border-[var(--border-subtle)] bg-[var(--bg-subtle)] space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <span className="font-mono-code text-[11px] font-medium tracking-wide text-[var(--text-secondary)]">
            {zoneTag}
          </span>

          {sessionActive ? (
            <span
              className={`cg-status-enter inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium border ${
                mitmCompromised
                  ? "bg-[var(--warn-bg)] text-[var(--warn-ink)] border-[var(--warn-border)]"
                  : "bg-[var(--trust-bg)] text-[var(--trust-tint-ink)] border-[var(--trust-border)]"
              }`}
            >
              {mitmCompromised ? (
                <ShieldAlertIcon className="w-3.5 h-3.5" />
              ) : (
                <ShieldCheckIcon className="w-3.5 h-3.5" />
              )}
              <span>{mitmCompromised ? "MITM Aktif" : "Terenkripsi"}</span>
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium bg-[var(--bg-surface)] text-[var(--text-secondary)] border border-[var(--border-subtle)]">
              <LockKeyIcon className="w-3.5 h-3.5" />
              <span>Belum Terhubung</span>
            </span>
          )}
        </div>

        <div className="flex items-center gap-2.5">
          <span className="inline-flex items-center justify-center w-8 h-8 rounded-full bg-[var(--cta-solid)] text-[var(--cta-ink)] text-xs font-semibold shrink-0">
            {displayName.charAt(0)}
          </span>
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-[var(--text-primary)] leading-tight">
              {displayName}
            </h2>
            <p className="text-xs text-[var(--text-secondary)] truncate">
              {roleLabel}
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3 text-xs pt-2.5 border-t border-[var(--border-subtle)]">
          <div>
            <span className="text-[var(--text-secondary)] block">
              Identity ID
            </span>
            <code className="font-mono-code text-[var(--text-primary)]">
              {snapshot?.identity_short_id ?? "Memuat"}
            </code>
          </div>
          <div>
            <span className="text-[var(--text-secondary)] block">
              Session Fingerprint
            </span>
            <code className="font-mono-code font-semibold text-[var(--text-primary)]">
              {fingerprint ?? "Tidak ada"}
            </code>
          </div>
        </div>
      </div>

      {/* Daftar Pesan & File Terdekripsi */}
      <div className="flex-1 overflow-y-auto p-4 space-y-3 bg-[var(--bg-surface)]">
        {messages.length === 0 ? (
          <div className="h-full min-h-[240px] flex flex-col items-center justify-center text-center px-4">
            <span className="w-10 h-10 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-subtle)] flex items-center justify-center text-[var(--text-secondary)] mb-2.5">
              <LockKeyIcon className="w-5 h-5" />
            </span>
            <p className="text-sm font-medium text-[var(--text-primary)]">
              {sessionActive
                ? "Belum ada pesan di sesi ini"
                : "Sesi E2EE belum dimulai"}
            </p>
            <p className="text-xs text-[var(--text-secondary)] mt-1 max-w-[240px]">
              {sessionActive
                ? `Kirim teks atau lampiran file dari form di bawah atas nama ${displayName}.`
                : "Tekan Initialize Session di atas untuk menjalankan handshake ECDH dan ECDSA."}
            </p>
          </div>
        ) : (
          messages.map((msg) => {
            const isSent = msg.direction === "sent";
            const isRejected = msg.status !== "OK";

            if (isRejected) {
              return (
                <article
                  key={msg.message_id}
                  className="cg-item-enter p-3 rounded-md border border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 font-semibold">
                    <span className="inline-flex items-center gap-1.5">
                      <ShieldAlertIcon className="w-4 h-4 shrink-0" />
                      <span>
                        {msg.status === "REJECTED_TAMPERED"
                          ? "Paket Ditolak: Integritas Rusak"
                          : "Paket Ditolak: Replay Attack"}
                      </span>
                    </span>
                    <span className="font-mono-code">seq #{msg.seq_id}</span>
                  </div>
                  <p>{msg.error_reason}</p>
                </article>
              );
            }

            return (
              <article
                key={msg.message_id}
                className={`cg-item-enter flex flex-col ${
                  isSent ? "items-end" : "items-start"
                }`}
              >
                <div
                  className={`max-w-[92%] rounded-lg px-3.5 py-2.5 border text-sm ${
                    isSent
                      ? "bg-[var(--accent-tint)] border-[var(--accent-border)] text-[var(--text-primary)]"
                      : "bg-[var(--bg-subtle)] border-[var(--border-subtle)] text-[var(--text-primary)]"
                  }`}
                >
                  <div className="flex items-center justify-between gap-3 text-[11px] text-[var(--text-secondary)] mb-1">
                    <span className="font-semibold text-[var(--text-primary)]">
                      {isSent
                        ? `${displayName} (Terkirim)`
                        : `${msg.sender === "alice" ? "Alice" : "Bob"} (Terdekripsi)`}
                    </span>
                    <span className="font-mono-code">
                      seq #{msg.seq_id} · {formatTime(msg.timestamp)}
                    </span>
                  </div>

                  {msg.text ? (
                    <p className="whitespace-pre-wrap break-words leading-relaxed">
                      {msg.text}
                    </p>
                  ) : null}

                  {msg.message_type === "file" && msg.filename ? (
                    <div className="mt-2 pt-2 border-t border-[var(--border-subtle)] space-y-1.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium break-all">
                          {msg.filename} ({formatBytes(msg.file_size_bytes)})
                        </span>
                        <a
                          href={getFileDownloadUrl(nodeId, msg.message_id)}
                          download={msg.filename}
                          className="cg-btn inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[var(--bg-surface)] border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-canvas)] font-medium shrink-0"
                        >
                          <DownloadFileIcon className="w-3.5 h-3.5" />
                          <span>Unduh</span>
                        </a>
                      </div>
                      {msg.decrypted_sha256 ? (
                        <div className="font-mono-code text-[11px] text-[var(--text-secondary)] break-all">
                          SHA-256: {msg.decrypted_sha256.slice(0, 20)}...{" "}
                          <span className="font-sans font-semibold text-[var(--trust-ink)]">
                            {msg.checksum_match ? "(Checksum Cocok)" : "(Mismatch)"}
                          </span>
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              </article>
            );
          })
        )}
      </div>

      {/* Form Kirim Pesan / File */}
      <form
        onSubmit={handleSubmit}
        className="p-3.5 border-t border-[var(--border-subtle)] bg-[var(--bg-subtle)] space-y-2.5"
      >
        {formError ? (
          <p
            role="alert"
            className="cg-item-enter text-xs font-medium text-[var(--danger-tint-ink)] bg-[var(--danger-bg)] border border-[var(--danger-border)] rounded px-2.5 py-1.5"
          >
            {formError}
          </p>
        ) : null}

        {selectedFile ? (
          <div className="cg-item-enter flex items-center justify-between gap-2 text-xs bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded px-2.5 py-1.5">
            <span className="truncate font-medium">
              Lampiran: {selectedFile.name} ({formatBytes(selectedFile.size)})
            </span>
            <button
              type="button"
              onClick={() => {
                setSelectedFile(null);
                if (fileRef.current) fileRef.current.value = "";
              }}
              className="cg-btn text-[var(--danger-ink)] font-semibold px-1.5 py-0.5"
            >
              Hapus
            </button>
          </div>
        ) : null}

        <div>
          <label
            htmlFor={inputId}
            className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
          >
            Pesan untuk {nodeId === "alice" ? "Bob" : "Alice"}
          </label>
          <input
            id={inputId}
            type="text"
            value={text}
            onChange={(e) => setText(e.target.value)}
            disabled={!sessionActive || sending}
            placeholder={
              sessionActive
                ? `Tulis pesan sebagai ${displayName}...`
                : "Jalankan handshake lebih dulu..."
            }
            className="w-full min-h-[44px] px-3 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-sm text-[var(--text-primary)] placeholder:text-[var(--text-secondary)] disabled:opacity-60"
          />
        </div>

        <div className="flex items-center justify-between gap-2">
          <div>
            <input
              ref={fileRef}
              id={fileInputId}
              type="file"
              accept=".txt,.pdf,.png,.jpg,.jpeg"
              onChange={handleFileChange}
              disabled={!sessionActive || sending}
              className="sr-only"
            />
            <label
              htmlFor={fileInputId}
              className={`cg-btn min-h-[44px] px-3 inline-flex items-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-canvas)] ${
                !sessionActive || sending ? "opacity-50 pointer-events-none" : ""
              }`}
            >
              <FileAttachIcon className="w-4 h-4" />
              <span>Pilih File</span>
            </label>
          </div>

          <button
            type="submit"
            disabled={!sessionActive || sending}
            className="cg-btn min-h-[44px] px-4 rounded-md bg-[var(--cta-solid)] hover:bg-[var(--cta-hover)] text-[var(--cta-ink)] text-sm font-medium disabled:opacity-50"
          >
            {sending ? "Mengenkripsi..." : "Enkripsi & Kirim"}
          </button>
        </div>
      </form>
    </section>
  );
}
