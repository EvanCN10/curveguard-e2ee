"use client";

import { useEffect, useRef, useState } from "react";
import type { SessionInitResponse } from "@/lib/types";
import { ShieldAlertIcon, ShieldCheckIcon } from "./Icons";

interface HandshakeModalProps {
  open: boolean;
  session: SessionInitResponse;
  onClose: () => void;
}

function maskHex(hexValue: string | null): string {
  if (!hexValue) return "Belum terbentuk";
  return `${hexValue.slice(0, 12)}........................................${hexValue.slice(-8)}`;
}

export function HandshakeModal({ open, session, onClose }: HandshakeModalProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [revealSecrets, setRevealSecrets] = useState(false);

  // Sinkronkan native <dialog> via showModal() dan close()
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  // Fallback light-dismiss apabila browser belum mendukung atribut closedby="any"
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog || "closedBy" in HTMLDialogElement.prototype) return;

    const isOutside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect();
      return (
        e.clientX < r.left ||
        e.clientX > r.right ||
        e.clientY < r.top ||
        e.clientY > r.bottom
      );
    };

    let pressedOutside = false;
    const onPointerDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onPointerUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e)) {
        dialog.close();
      }
    };

    dialog.addEventListener("pointerdown", onPointerDown);
    dialog.addEventListener("pointerup", onPointerUp);
    return () => {
      dialog.removeEventListener("pointerdown", onPointerDown);
      dialog.removeEventListener("pointerup", onPointerUp);
    };
  }, []);

  function handleDialogClose() {
    const dialog = dialogRef.current;
    if (dialog) {
      dialog.returnValue = "";
    }
    onClose();
  }

  return (
    <dialog
      ref={dialogRef}
      className="cg-dialog"
      aria-labelledby="ecc-inspector-title"
      onClose={handleDialogClose}
      {...({ closedby: "any" } as Record<string, string>)}
    >
      <div className="p-4 sm:p-5 border-b border-[var(--border-subtle)] bg-[var(--bg-subtle)] flex items-center justify-between gap-4">
        <div>
          <span className="font-mono-code text-[11px] text-[var(--text-secondary)] block">
            CURVE INSPECTOR · NIST P-256 (SECP256R1)
          </span>
          <h1
            id="ecc-inspector-title"
            className="text-lg font-semibold text-[var(--text-primary)]"
          >
            ECC Parameter &amp; Coordinate Inspector
          </h1>
          <p className="text-xs text-[var(--text-secondary)]">
            Persamaan kurva: y^2 = x^3 + ax + b (mod p), ukuran kunci 256-bit
          </p>
        </div>

        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          autoFocus
          className="cg-btn min-h-[44px] px-4 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-sm font-medium text-[var(--text-primary)] hover:bg-[var(--bg-canvas)] shrink-0"
        >
          Tutup
        </button>
      </div>

      <div className="p-4 sm:p-5 overflow-y-auto space-y-5 text-sm">
        {/* Trace Langkah Handshake */}
        <section aria-label="Tahapan handshake ECDH dan ECDSA" className="space-y-2.5">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Alur Handshake Sesi Terkini ({session.status})
          </h2>

          {session.steps.length === 0 ? (
            <p className="text-xs text-[var(--text-secondary)] p-3 rounded border border-[var(--border-subtle)] bg-[var(--bg-subtle)]">
              Belum ada handshake yang dijalankan. Klik Initialize Session pada workbench terlebih dahulu.
            </p>
          ) : (
            <ol className="space-y-2">
              {session.steps.map((step) => {
                const isErr = step.status === "error";
                const isWarn = step.status === "warning";
                const styleClass = isErr
                  ? "border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-tint-ink)]"
                  : isWarn
                  ? "border-[var(--warn-border)] bg-[var(--warn-bg)] text-[var(--warn-ink)]"
                  : "border-[var(--trust-border)] bg-[var(--trust-bg)] text-[var(--trust-tint-ink)]";

                return (
                  <li
                    key={step.step_number}
                    className={`cg-item-enter p-3 rounded-md border text-xs space-y-1 ${styleClass}`}
                  >
                    <div className="flex items-center justify-between gap-2 font-semibold">
                      <span className="inline-flex items-center gap-1.5">
                        {isErr || isWarn ? (
                          <ShieldAlertIcon className="w-4 h-4 shrink-0" />
                        ) : (
                          <ShieldCheckIcon className="w-4 h-4 shrink-0" />
                        )}
                        <span>
                          Langkah {step.step_number}: {step.title}
                        </span>
                      </span>
                      <span>{step.actor}</span>
                    </div>
                    <p>{step.detail}</p>
                  </li>
                );
              })}
            </ol>
          )}
        </section>

        {/* Koordinat Titik Kurva Eliptik (x, y) */}
        <section aria-label="Koordinat titik kunci publik ephemeral" className="space-y-2.5">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Koordinat Titik Kurva Publik Ephemeral Q = d * G
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {[
              { title: "Alice (Q_A,eph)", node: session.alice },
              { title: "Bob (Q_B,eph)", node: session.bob },
            ].map(({ title, node }) => (
              <div
                key={node.node_id}
                className="p-3 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-subtle)] space-y-2 text-xs"
              >
                <div className="flex items-center justify-between font-semibold">
                  <span>{title}</span>
                  <span className="font-mono-code">
                    FP: {node.fingerprint ?? "-"}
                  </span>
                </div>
                {node.ephemeral_coords ? (
                  <div className="font-mono-code text-[11px] space-y-1 break-all">
                    <div>
                      <span className="text-[var(--text-secondary)]">x: </span>
                      <span>{node.ephemeral_coords.x_hex}</span>
                    </div>
                    <div>
                      <span className="text-[var(--text-secondary)]">y: </span>
                      <span>{node.ephemeral_coords.y_hex}</span>
                    </div>
                  </div>
                ) : (
                  <p className="text-[var(--text-secondary)]">
                    Kunci ephemeral belum dibangkitkan.
                  </p>
                )}
              </div>
            ))}
          </div>

          {session.mallory_coords ? (
            <div className="p-3 rounded-md border border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] space-y-1.5 text-xs">
              <div className="font-semibold">
                Mallory Ephemeral Key (Q_M,eph) yang Diinjeksikan via MITM
              </div>
              <div className="font-mono-code text-[11px] break-all space-y-1">
                <div>x: {session.mallory_coords.x_hex}</div>
                <div>y: {session.mallory_coords.y_hex}</div>
              </div>
            </div>
          ) : null}
        </section>

        {/* Raw Shared Secret & Derived HKDF Key (dengan tombol Reveal) */}
        <section aria-label="Shared secret dan kunci turunan HKDF" className="space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              ECDH Shared Secret (x_S) &amp; HKDF-SHA256 Session Key
            </h2>
            <button
              type="button"
              onClick={() => setRevealSecrets((prev) => !prev)}
              aria-pressed={revealSecrets}
              className="cg-btn min-h-[36px] px-3 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]"
            >
              {revealSecrets ? "Sembunyikan Nilai Penuh" : "Reveal Nilai Kunci"}
            </button>
          </div>

          <div className="p-3 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-subtle)] font-mono-code text-[11px] space-y-2 break-all">
            <div>
              <span className="text-[var(--text-secondary)] block">
                Alice x_S (Raw ECDH 256-bit):
              </span>
              <span>
                {revealSecrets
                  ? session.alice.raw_shared_secret_hex ?? "Belum terbentuk"
                  : maskHex(session.alice.raw_shared_secret_hex)}
              </span>
            </div>
            <div>
              <span className="text-[var(--text-secondary)] block">
                Bob x_S (Raw ECDH 256-bit):
              </span>
              <span>
                {revealSecrets
                  ? session.bob.raw_shared_secret_hex ?? "Belum terbentuk"
                  : maskHex(session.bob.raw_shared_secret_hex)}
              </span>
            </div>
            <div>
              <span className="text-[var(--text-secondary)] block">
                HKDF Salt (SHA-256 deterministik per sesi):
              </span>
              <span>
                {revealSecrets
                  ? session.alice.hkdf_salt_hex ?? "Belum terbentuk"
                  : maskHex(session.alice.hkdf_salt_hex)}
              </span>
            </div>
            <div>
              <span className="text-[var(--text-secondary)] block">
                Derived AES-256-GCM Key (Alice):
              </span>
              <span>
                {revealSecrets
                  ? session.alice.session_key_hex ?? "Belum terbentuk"
                  : maskHex(session.alice.session_key_hex)}
              </span>
            </div>
          </div>
        </section>
      </div>
    </dialog>
  );
}
