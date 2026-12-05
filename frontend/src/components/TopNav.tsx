"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { CurveMarkIcon, MoonIcon, SunIcon } from "./Icons";

export function TopNav() {
  const pathname = usePathname();
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
    const current = document.documentElement.getAttribute("data-theme");
    if (current === "dark" || current === "light") {
      setTheme(current);
    }
  }, []);

  function toggleTheme() {
    const nextTheme = theme === "light" ? "dark" : "light";
    setTheme(nextTheme);
    document.documentElement.setAttribute("data-theme", nextTheme);
    try {
      localStorage.setItem("curveguard-theme", nextTheme);
    } catch {
      // ignore storage failure in private browsing
    }
  }

  const navItems = [
    { href: "/", label: "E2EE Workbench" },
    { href: "/benchmark", label: "Benchmark Lab" },
  ];

  return (
    <header className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]">
      <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-2 sm:py-0 sm:h-16 flex flex-wrap sm:flex-nowrap items-center justify-between gap-2 sm:gap-4">
        <Link
          href="/"
          className="cg-btn flex items-center gap-2.5 text-[var(--text-primary)] font-semibold tracking-tight min-h-[44px]"
        >
          <span className="w-8 h-8 rounded-full bg-[var(--cta-solid)] text-[var(--cta-ink)] flex items-center justify-center shrink-0">
            <CurveMarkIcon className="w-4 h-4" />
          </span>
          <span className="text-base sm:text-lg tracking-tight">CurveGuard</span>
          <span className="hidden md:inline-block text-[11px] font-mono-code px-2 py-0.5 rounded border border-[var(--border-subtle)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
            NIST P-256
          </span>
        </Link>

        {/* Circular theme utility control mirroring the video's clean header utility button */}
        <button
          type="button"
          onClick={toggleTheme}
          aria-label={
            mounted
              ? theme === "light"
                ? "Aktifkan mode gelap"
                : "Aktifkan mode terang"
              : "Ubah tema tampilan"
          }
          title={
            mounted
              ? theme === "light"
                ? "Aktifkan mode gelap"
                : "Aktifkan mode terang"
              : "Ubah tema"
          }
          className="cg-btn sm:order-3 w-11 h-11 inline-flex items-center justify-center rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] shrink-0"
        >
          {mounted && theme === "dark" ? (
            <SunIcon className="w-4 h-4" />
          ) : (
            <MoonIcon className="w-4 h-4" />
          )}
        </button>

        <nav
          aria-label="Navigasi utama"
          className="w-full sm:w-auto sm:ml-auto sm:order-2 grid grid-cols-2 sm:flex items-center gap-2"
        >
          {navItems.map((item) => {
            const isActive = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={isActive ? "page" : undefined}
                className={`cg-btn px-3.5 min-h-[44px] inline-flex items-center justify-center rounded-md text-sm font-medium text-center border ${
                  isActive
                    ? "bg-[var(--bg-subtle)] text-[var(--text-primary)] border-[var(--border-strong)] font-semibold"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] border-[var(--border-subtle)] sm:border-transparent"
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
