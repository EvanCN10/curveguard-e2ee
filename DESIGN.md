# DESIGN.md: CurveGuard (`curveguard-e2ee`)

> Extracted from the reference editorial recording and tailored to CurveGuard as a cryptographic E2EE workbench, zero-knowledge relay sniffer, and quantitative ECC vs RSA benchmark lab.

Dial: `ENERGY 2 / RHYTHM 2 / MOTION 2`

Reading this as: Technical cryptographic workbench & security lab for students and engineers, in a warm-stone architectural editorial instrument style, dial `ENERGY 2 / RHYTHM 2 / MOTION 2`.

---

## 1. Visual Identity & Core Motif

- **Brand Character:** High-trust technical instrument, inspired by archival Swiss engineering manuals and modern operations ledgers rather than generic neon-dark cybersecurity clichés.
- **Identity Motif:**
  1. Numbered monospace index labels (`01 · CLIENT NODE A`, `02 · UNTRUSTED RELAY`, `03 · CLIENT NODE B`) paired with fine hairline borders.
  2. Crisp display sans headlines anchored by a single italic editorial serif accent word (`Instrument Serif`) on page titles.
  3. Solid obsidian primary CTA paired with burnt terracotta for active protocol warnings and interception alerts.

---

## 2. Color System (Light & Dark Modes, WCAG AA Verified)

Active core palette: **Obsidian Ink** (`#141413`), **Warm Alabaster Stone** (`#F7F5F0`), **Burnt Terracotta Accent** (`#B84714` / `#F08A5D`), plus semantic trust/danger tokens strictly reserved for cryptographic verification states.

### Light Mode (`:root`)

| Token | Hex | Role | Verified Contrast |
| :--- | :--- | :--- | :--- |
| `--bg-canvas` | `#F7F5F0` | Warm stone paper page canvas | Base |
| `--bg-surface` | `#FFFFFF` | Elevated instrument card & table surface | Base |
| `--bg-subtle` | `#EFECE5` | Warm putty header, inset hex blocks, table head | Base |
| `--border-subtle` | `#E2DDD4` | Structural hairline dividers | Hairline |
| `--border-strong` | `#757066` | Interactive control borders & focus edges | 4.92:1 on `#FFFFFF` |
| `--text-primary` | `#141413` | Primary headlines & body ink | 16.92:1 on canvas, 18.43:1 on surface |
| `--text-secondary` | `#57534E` | Captions, metadata, field labels | 7.00:1 on canvas, 7.63:1 on surface |
| `--cta-solid` | `#141413` | Primary action button background | 18.43:1 with `#FFFFFF` ink |
| `--cta-hover` | `#2B2A28` | Primary action hover surface | > 14:1 |
| `--cta-ink` | `#FFFFFF` | Primary action button text | 18.43:1 |
| `--accent-solid` | `#B84714` | Burnt terracotta active highlight | 5.32:1 with `#FFFFFF` ink |
| `--accent-text` | `#B84714` | Active navigation & metric highlights | 5.32:1 on `#FFFFFF` |
| `--accent-tint` | `#FDF1EB` | Sent message & active subtle surface | 7.21:1 with `#8E330B` |
| `--trust-ink` | `#166547` | Verified ECDSA / SHA-256 / speedup metrics | 7.03:1 on `#FFFFFF` |
| `--trust-bg` | `#EAF5F0` | Verified session banner & badge background | 8.22:1 with `#115239` |
| `--danger-ink` | `#B42318` | InvalidTag / Replay / MITM block text | 6.57:1 on `#FFFFFF` |
| `--danger-bg` | `#FDEEEC` | Rejected packet & MITM warning surface | 7.37:1 with `#991B1B` |
| `--warn-ink` | `#8A3D0E` | Unprotected mode (no ECDSA) caution ink | 7.00:1 on `#FEF4E4` |

### Dark Mode (`[data-theme="dark"]`)

| Token | Hex | Role | Verified Contrast |
| :--- | :--- | :--- | :--- |
| `--bg-canvas` | `#111211` | Deep architectural charcoal canvas | Base |
| `--bg-surface` | `#191B1A` | Elevated dark stone instrument card | Base |
| `--bg-subtle` | `#222523` | Inset header & hex payload surface | Base |
| `--border-subtle` | `#2F3330` | Structural hairline dividers | Hairline |
| `--border-strong` | `#6E746F` | Interactive control borders | 3.62:1 on `#191B1A` |
| `--text-primary` | `#F3F1EC` | Warm alabaster primary ink | 16.63:1 on canvas, 15.34:1 on surface |
| `--text-secondary` | `#B5B0A8` | Secondary metadata & labels | 8.71:1 on canvas, 8.03:1 on surface |
| `--cta-solid` | `#F3F1EC` | Inverted alabaster primary CTA | 16.33:1 with `#141413` ink |
| `--cta-hover` | `#E3DFD7` | Primary CTA hover | > 14:1 |
| `--cta-ink` | `#141413` | Primary CTA dark ink | 16.33:1 |
| `--accent-solid` | `#C24D18` | Copper terracotta button surface | 4.81:1 with `#FFFFFF` ink |
| `--accent-text` | `#F08A5D` | Copper accent text & active tab markers | 7.01:1 on `#191B1A` |
| `--accent-tint` | `#2D1B13` | Sent message & active surface | 7.98:1 with `#F5A07A` |
| `--trust-ink` | `#52C99C` | Verified ECDSA / SHA-256 / speedup metrics | 8.40:1 on `#191B1A` |
| `--trust-bg` | `#122820` | Verified session banner background | 8.94:1 with `#6CD8AE` |
| `--danger-ink` | `#FF837A` | Rejected packet & MITM block text | 7.24:1 on `#191B1A` |
| `--danger-bg` | `#301718` | Rejected packet & MITM warning surface | 8.16:1 with `#FF9A92` |
| `--warn-ink` | `#F5B841` | Caution banner text | 8.76:1 on `#2D2211` |

---

## 3. Typography System

- **Primary Sans (`Plus Jakarta Sans`):** Clean geometric-humanist sans for UI controls, body copy, and display headings (`--font-sans`). Chosen for high legibility in dense technical labels without looking like default Inter/Geist.
- **Editorial Serif Accent (`Instrument Serif` Italic):** Applied strictly to one focal italic word inside page H1 titles (`Workbench`, `RSA`) via `.font-editorial-italic` (`--font-serif`) to carry the reference video's editorial craft into CurveGuard without sacrificing UI scan speed.
- **Technical Monospace (`IBM Plex Mono`):** Reserved strictly for hex coordinates `(x, y)`, `nonce_hex`, `auth_tag_hex`, sequence IDs (`seq #1`), numbered zone tags (`01`, `02`, `03`), and measured benchmark tables (`--font-mono`).

---

## 4. Layout Structure & Hierarchy

1. **Header (`TopNav`):** White/obsidian bordered bar with circular emblem + `CurveGuard`, subtle `NIST P-256` mono label, active-border navigation (`E2EE Workbench`, `Benchmark Lab`), and a circular `44x44` theme toggle button. Adapts cleanly into 2 balanced rows below `640px` width.
2. **Workbench Page (`/`):**
   - **Asymmetric Editorial Lead:** Left column holds the numbered protocol label, H1 display title, concise explanation, and static 3-point crypto stack index; right column holds the mechanical toggle switches and action buttons (`Initialize Session`, `Inspect ECC`, `Reset`).
   - **Framed Workbench Container:** Single unified outer architectural frame containing:
     - Top live session run bar (status icon, fingerprint summary, and modal trigger).
     - Mobile tab switcher below `lg` (`Alice` | `Relay` | `Bob`).
     - 3-column split-screen (`ClientPanel` Alice | `RelayAttackerPanel` | `ClientPanel` Bob) separated by crisp vertical hairlines.
     - Bottom 3-column live telemetry footer displaying strictly real state metrics: transmitted packet count, blocked attack count, and active session key state.
3. **Benchmark Page (`/benchmark`):**
   - Asymmetric header with iteration selector (`20`, `50`, `100`) and obsidian `Jalankan Benchmark` CTA.
   - 4-column typographic metric strip separated by vertical hairlines (mirroring the reference video's clean typographic stat strip, wired strictly to measured Python benchmark results).
   - Responsive `@container` table and 2 question-titled Recharts bar charts themed to the warm-stone & terracotta/forest palette.

---

## 5. Per-Element Motion Choreography (`MOTION 2`)

All non-essential animations honor `@media (prefers-reduced-motion: reduce)` and avoid infinite idle loops:

1. **Section & Panel Staggered Entrance (`.cg-reveal`, `.cg-delay-1..3`):** `420ms cubic-bezier(0.22, 1, 0.36, 1)` translating `10px` vertically on mount to clarify page reading order (lead header -> framed workbench -> columns).
2. **Live Message & Packet Arrival (`.cg-item-enter`):** `260ms cubic-bezier(0.22, 1, 0.36, 1)` (`translateY(8px)` -> `0`, opacity `0` -> `1`) triggered whenever a new encrypted message or wire packet enters the list so users notice real-time relay transmission.
3. **Session Status Transition (`.cg-status-enter`):** `240ms cubic-bezier(0.22, 1, 0.36, 1)` triggered by key change on the session status banner when switching between `IDLE`, `ESTABLISHED`, `ESTABLISHED_MITM_COMPROMISED`, and `ABORTED_MITM_DETECTED`.
4. **Mechanical Sliding Switches (`.cg-switch-track`, `.cg-switch-thumb`):** `200ms cubic-bezier(0.22, 1, 0.36, 1)` physical thumb travel inside `ECDSA Auth` and `Simulasi MITM` switches to make security posture toggles unmistakable.
5. **Tactile Control Press (`.cg-btn`):** `160ms ease` color/border transition plus subtle `scale(0.985)` press response on active buttons.
6. **Native `<dialog>` Top-Layer Transition (`dialog.cg-dialog`):** Follows Modern Web Guidance (`@starting-style`, `transition-behavior: allow-discrete`, `overlay`, and `::backdrop` fade over `240ms` with `100ms` fade under reduced motion).

---

## 6. Written Design Rationale (Rule R-31)

- **Why Warm Stone + Obsidian + Burnt Terracotta?** Separates CurveGuard from generic dark-neon security templates while providing high contrast (up to 18.43:1) and immediate visual focus on the terracotta attacker alerts.
- **Why Asymmetric Lead + Framed Split-Screen?** Creates a clear focal hierarchy: configure protocol parameters at the top right, then inspect Alice, Relay, and Bob inside one unified laboratory frame with live telemetry below.
- **Why `Plus Jakarta Sans` + `Instrument Serif` + `IBM Plex Mono`?** Balances readable UI controls, editorial distinction in page titles, and tabular precision for hex coordinates and ciphertexts.
- **Why Purposeful `cubic-bezier(0.22, 1, 0.36, 1)` Motion?** Guides attention directly to state transitions (new packets, switch flips, modal opening) without perpetual background loops.
