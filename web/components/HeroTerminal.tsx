"use client";

import { useEffect, useState } from "react";

const SCRIPT: { text: string; tone?: string; delay: number }[] = [
  { text: "❯ sudo ./QuantumLockScript.py", tone: "text-fg", delay: 500 },
  { text: "CyberSec Toolkit 2025 — Enhanced Edition", tone: "text-green", delay: 300 },
  { text: "[✓] dependencies ok   [✓] threat db ready   [✓] output → cybersec_output_20251222", tone: "text-fg-3", delay: 250 },
  { text: "Select a tool (0-27): 4", tone: "text-fg", delay: 600 },
  { text: "Target Range: 192.168.1.0/28", tone: "text-fg", delay: 500 },
  { text: "[masscan] discovering hosts … 4 up", tone: "text-cyan", delay: 500 },
  { text: "[nmap] 192.168.1.5   22/tcp ssh  OpenSSH 8.9p1 · 80/tcp http nginx 1.24 · 6379/tcp redis 5.0.7", tone: "text-fg", delay: 400 },
  { text: "[nmap] 192.168.1.9   445/tcp microsoft-ds · 3389/tcp ms-wbt-server", tone: "text-fg", delay: 400 },
  { text: "[+] finding (critical): redis open on 6379/tcp — no authentication by default", tone: "text-red", delay: 450 },
  { text: "[+] finding (high): RDP exposed on 192.168.1.9", tone: "text-amber", delay: 450 },
  { text: "Vulnerability score  192.168.1.5  7.5/10 ███████▌  ", tone: "text-amber", delay: 350 },
  { text: "Report written: cybersec_output_20251222/cybersec_report.pdf", tone: "text-green", delay: 300 },
];

export default function HeroTerminal() {
  const [n, setN] = useState(0);
  useEffect(() => {
    if (n >= SCRIPT.length) { const t = setTimeout(() => setN(0), 6000); return () => clearTimeout(t); }
    const t = setTimeout(() => setN(n + 1), SCRIPT[n].delay);
    return () => clearTimeout(t);
  }, [n]);
  return (
    <div className="relative overflow-hidden rounded-xl border border-line-2 bg-bg-2 shadow-[0_30px_80px_-30px_rgba(92,240,140,0.25)]">
      <div className="flex items-center gap-1.5 border-b border-line px-3 py-2">
        <span className="h-2.5 w-2.5 rounded-full bg-red/80" /><span className="h-2.5 w-2.5 rounded-full bg-amber/80" /><span className="h-2.5 w-2.5 rounded-full bg-green/80" />
        <span className="ml-2 font-mono text-[11px] text-fg-3">quantum-lock — zsh — 110×28</span>
      </div>
      <div className="scanlines relative h-[300px] p-4 font-mono text-[12.5px] leading-relaxed sm:h-[320px]">
        {SCRIPT.slice(0, n).map((l, i) => (
          <div key={i} className={`line-in whitespace-pre-wrap ${l.tone ?? "text-fg"}`}>{l.text}</div>
        ))}
        {n < SCRIPT.length && <span className="caret text-green" aria-hidden />}
      </div>
    </div>
  );
}
