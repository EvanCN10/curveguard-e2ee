"use client";

import { useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { runBenchmark } from "@/lib/api";
import type { BenchmarkResponse } from "@/lib/types";

export function BenchmarkCharts() {
  const [iterations, setIterations] = useState<number>(100);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<BenchmarkResponse | null>(null);

  async function handleRun() {
    try {
      setError(null);
      setRunning(true);
      const res = await runBenchmark(iterations);
      setData(res);
    } catch (err) {
      setError(
        err instanceof Error
          ? `Gagal menjalankan benchmark: ${err.message}`
          : "Terjadi kesalahan saat benchmark."
      );
    } finally {
      setRunning(false);
    }
  }

  const chartData = data
    ? data.results.map((item) => ({
        name:
          item.algorithm === "ECC P-256 (secp256r1)"
            ? "ECC P-256"
            : item.algorithm,
        keygenMs: item.keygen_avg_ms,
        signMs: item.sign_avg_ms,
        verifyMs: item.verify_avg_ms,
        pubKeyDer: item.public_key_der_bytes,
        signatureBytes: item.signature_bytes,
      }))
    : [];

  return (
    <main className="max-w-[1440px] w-full mx-auto px-4 sm:px-6 py-6 sm:py-8 space-y-6">
      {/* Asymmetric Editorial Header & Benchmark Control */}
      <section className="cg-reveal grid grid-cols-1 lg:grid-cols-12 gap-6 items-end pb-2">
        <div className="lg:col-span-7 space-y-2.5">
          <div className="flex items-center gap-3 text-xs font-mono-code text-[var(--text-secondary)] tracking-wider">
            <span>02 · QUANTITATIVE CRYPTOGRAPHY LAB</span>
            <span className="hidden sm:block h-px flex-1 bg-[var(--border-subtle)]" />
          </div>
          <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-[var(--text-primary)] leading-[1.12]">
            Benchmark Lab: ECC P-256 vs{" "}
            <span className="font-editorial-italic font-normal text-[var(--accent-text)]">
              RSA
            </span>
          </h1>
          <p className="text-sm sm:text-base text-[var(--text-secondary)] max-w-2xl leading-relaxed">
            Pengukuran langsung latensi KeyGen, Signing, Verification, dan ukuran payload byte pada Python cryptography.
          </p>
        </div>

        <div className="lg:col-span-5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 flex flex-wrap items-end justify-between gap-3">
          <div className="flex-1 min-w-[170px]">
            <label
              htmlFor="benchmark-iterations"
              className="block text-xs font-medium text-[var(--text-secondary)] mb-1"
            >
              Jumlah Iterasi (N)
            </label>
            <select
              id="benchmark-iterations"
              value={iterations}
              onChange={(e) => setIterations(Number(e.target.value))}
              disabled={running}
              className="w-full min-h-[44px] px-3 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] text-sm text-[var(--text-primary)]"
            >
              <option value={20}>20 iterasi (Cepat)</option>
              <option value={50}>50 iterasi (Sedang)</option>
              <option value={100}>100 iterasi (Standar Uji)</option>
            </select>
          </div>

          <button
            type="button"
            onClick={handleRun}
            disabled={running}
            className="cg-btn min-h-[44px] px-5 rounded-lg bg-[var(--cta-solid)] hover:bg-[var(--cta-hover)] text-[var(--cta-ink)] text-sm font-semibold disabled:opacity-50"
          >
            {running ? "Menjalankan Pengujian..." : "Jalankan Benchmark"}
          </button>
        </div>
      </section>

      {error ? (
        <div
          role="alert"
          className="cg-item-enter p-4 rounded-xl border border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-tint-ink)] text-sm"
        >
          {error}
        </div>
      ) : null}

      {running ? (
        <section className="cg-status-enter rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-10 text-center space-y-2">
          <p className="text-sm font-semibold text-[var(--text-primary)]">
            Sedang mengukur {iterations} iterasi ECC P-256, RSA-2048, dan RSA-3072...
          </p>
          <p className="text-xs text-[var(--text-secondary)]">
            Pembangkitan bilangan prima RSA-3072 membutuhkan waktu beberapa detik.
          </p>
        </section>
      ) : null}

      {!running && !data ? (
        <section className="cg-reveal cg-delay-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-10 text-center space-y-2">
          <h2 className="text-base font-semibold text-[var(--text-primary)]">
            Belum ada hasil benchmark pada sesi ini
          </h2>
          <p className="text-sm text-[var(--text-secondary)] max-w-xl mx-auto">
            Pilih jumlah iterasi lalu klik Jalankan Benchmark untuk mengukur angka latensi dan ukuran kunci secara langsung dari backend Python.
          </p>
        </section>
      ) : null}

      {!running && data ? (
        <>
          {/* Architectural 4-Column Typographic Metric Strip */}
          <section
            aria-label="Ringkasan hasil terukur ECC P-256 dibanding RSA-3072"
            className="cg-reveal rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[var(--border-subtle)]"
          >
            <div className="p-5">
              <span className="font-mono-code text-xs text-[var(--text-secondary)] block">
                KEYGEN SPEEDUP (VS RSA-3072)
              </span>
              <span className="text-2xl sm:text-3xl font-bold text-[var(--trust-ink)] font-mono-code mt-1.5 block">
                {data.summary.keygen_speedup_vs_rsa3072}x lebih cepat
              </span>
            </div>
            <div className="p-5">
              <span className="font-mono-code text-xs text-[var(--text-secondary)] block">
                SIGNING SPEEDUP (VS RSA-3072)
              </span>
              <span className="text-2xl sm:text-3xl font-bold text-[var(--trust-ink)] font-mono-code mt-1.5 block">
                {data.summary.sign_speedup_vs_rsa3072}x lebih cepat
              </span>
            </div>
            <div className="p-5">
              <span className="font-mono-code text-xs text-[var(--text-secondary)] block">
                EFISIENSI PUBLIC KEY (DER)
              </span>
              <span className="text-2xl sm:text-3xl font-bold text-[var(--accent-text)] font-mono-code mt-1.5 block">
                {data.summary.pubkey_der_reduction_vs_rsa3072_pct}% lebih ringkas
              </span>
            </div>
            <div className="p-5">
              <span className="font-mono-code text-xs text-[var(--text-secondary)] block">
                DURASI UJI ({data.iterations} ITERASI)
              </span>
              <span className="text-2xl sm:text-3xl font-bold text-[var(--text-primary)] font-mono-code mt-1.5 block">
                {(data.total_elapsed_ms / 1000).toFixed(2)} detik
              </span>
            </div>
          </section>

          {/* Tabel Komparasi Kuantitatif */}
          <section className="cg-reveal cg-delay-1 space-y-2.5">
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              Tabel Metrik Performa &amp; Ukuran Kunci ({data.iterations} Iterasi)
            </h2>
            <div
              tabIndex={0}
              role="region"
              aria-labelledby="benchmark-table-caption"
              className="table-wrapper"
            >
              <table className="cg-table">
                <caption id="benchmark-table-caption" className="sr-only">
                  Perbandingan latensi rata-rata dan ukuran byte antara ECC P-256, RSA-2048, dan RSA-3072
                </caption>
                <thead>
                  <tr>
                    <th>Algoritma</th>
                    <th>Level Keamanan</th>
                    <th>KeyGen (ms)</th>
                    <th>Sign (ms)</th>
                    <th>ECDH (ms)</th>
                    <th>Verify (ms)</th>
                    <th>PubKey DER (B)</th>
                    <th>Signature (B)</th>
                  </tr>
                </thead>
                <tbody>
                  {data.results.map((row) => (
                    <tr key={row.algorithm}>
                      <th>{row.algorithm}</th>
                      <td data-label="Level Keamanan">{row.security_level_bits}-bit</td>
                      <td data-label="KeyGen (ms)" className="font-mono-code">
                        {row.keygen_avg_ms}
                      </td>
                      <td data-label="Sign (ms)" className="font-mono-code">
                        {row.sign_avg_ms}
                      </td>
                      <td data-label="ECDH (ms)" className="font-mono-code">
                        {row.ecdh_avg_ms !== null ? row.ecdh_avg_ms : "-"}
                      </td>
                      <td data-label="Verify (ms)" className="font-mono-code">
                        {row.verify_avg_ms}
                      </td>
                      <td data-label="PubKey DER (B)" className="font-mono-code">
                        {row.public_key_der_bytes}
                      </td>
                      <td data-label="Signature (B)" className="font-mono-code">
                        {row.signature_bytes}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Grafik Pertanyaan-Spesifik */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <section className="cg-reveal cg-delay-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-3">
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Berapa rata-rata waktu Key Generation (ms) ECC P-256 dibanding RSA?
              </h2>
              <div className="h-72 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" />
                    <XAxis dataKey="name" tick={{ fill: "var(--text-secondary)", fontSize: 12 }} />
                    <YAxis tick={{ fill: "var(--text-secondary)", fontSize: 12 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "var(--bg-surface)",
                        borderColor: "var(--border-strong)",
                        color: "var(--text-primary)",
                      }}
                    />
                    <Bar
                      dataKey="keygenMs"
                      name="KeyGen (ms)"
                      fill="var(--chart-primary)"
                      radius={[4, 4, 0, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>

            <section className="cg-reveal cg-delay-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-3">
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Bagaimana ukuran Public Key DER &amp; Signature (bytes) pada keamanan 128-bit?
              </h2>
              <div className="h-72 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" />
                    <XAxis dataKey="name" tick={{ fill: "var(--text-secondary)", fontSize: 12 }} />
                    <YAxis tick={{ fill: "var(--text-secondary)", fontSize: 12 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "var(--bg-surface)",
                        borderColor: "var(--border-strong)",
                        color: "var(--text-primary)",
                      }}
                    />
                    <Legend />
                    <Bar
                      dataKey="pubKeyDer"
                      name="Public Key DER (bytes)"
                      fill="var(--chart-trust)"
                      radius={[4, 4, 0, 0]}
                    />
                    <Bar
                      dataKey="signatureBytes"
                      name="Signature (bytes)"
                      fill="var(--chart-accent)"
                      radius={[4, 4, 0, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>
          </div>
        </>
      ) : null}
    </main>
  );
}
