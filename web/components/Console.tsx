"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import clsx from "clsx";
import { Download, FileJson, FileText, PanelLeft, PanelRight, Trash2 } from "lucide-react";
import { COMMANDS, SAMPLE_AUTH_LOG, SAMPLE_FIREWALL, findCommand } from "@/lib/sim";
import { CATEGORIES, MODULES, byNumber } from "@/lib/modules";
import { download, reportJson, reportText, summarize, SEV_ORDER } from "@/lib/report";
import type { Finding, Line } from "@/lib/types";
import MetricsPanel from "./MetricsPanel";

interface Entry { id: number; line: Line }

const BANNER: Line[] = [
  { kind: "text", text: "  ___  _   _   _   _  _ _____ _   _ __  __   _    ___   ___ _  __", tone: "accent" },
  { kind: "text", text: " / _ \\| | | | /_\\ | \\| |_   _| | | |  \\/  | | |  / _ \\ / __| |/ /", tone: "accent" },
  { kind: "text", text: "| (_) | |_| |/ _ \\| .` | | | | |_| | |\\/| | | |_| (_) | (__| ' < ", tone: "accent" },
  { kind: "text", text: " \\__\\_\\\\___//_/ \\_\\_|\\_| |_|  \\___/|_|  |_| |____\\___/ \\___|_|\\_\\", tone: "accent" },
  { kind: "blank" },
  { kind: "text", text: "CyberSec Toolkit 2025 — Enhanced Edition · browser simulation build", tone: "dim" },
  { kind: "text", text: "Every result below is generated locally in your browser. No packets leave this page.", tone: "warn" },
  { kind: "blank" },
  { kind: "text", text: "Type `help` for commands, `modules` for the 27-module menu, or a module number (e.g. `4`).", tone: "info" },
  { kind: "text", text: "Try:  scan 192.168.1.0/28   ·   phish http://paypa1-secure-login.xyz/verify   ·   hash 5f4dcc3b5aa765d61d8327deb882cf99", tone: "dim" },
];

const STORAGE = "quantum-lock.findings";

export default function Console() {
  const [entries, setEntries] = useState<Entry[]>(() => BANNER.map((line, i) => ({ id: i, line })));
  const [input, setInput] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState(-1);
  const [running, setRunning] = useState(false);
  const [pending, setPending] = useState<{ label: string; command: string } | null>(null);
  const [buffer, setBuffer] = useState("");
  const [findings, setFindings] = useState<Finding[]>([]);
  const [leftOpen, setLeftOpen] = useState(false);
  const [rightOpen, setRightOpen] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const idRef = useRef(1000);
  const inputRef = useRef<HTMLInputElement>(null);
  const endRef = useRef<HTMLDivElement>(null);
  const findingsRef = useRef<Finding[]>([]);
  const bufferRef = useRef("");
  bufferRef.current = buffer;

  useEffect(() => {
    try {
      const saved = localStorage.getItem(STORAGE);
      if (saved) { const f = JSON.parse(saved) as Finding[]; setFindings(f); findingsRef.current = f; }
    } catch { /* ignore */ }
    setLoaded(true);
  }, []);
  useEffect(() => { if (loaded) localStorage.setItem(STORAGE, JSON.stringify(findings)); findingsRef.current = findings; }, [findings, loaded]);
  useEffect(() => { endRef.current?.scrollIntoView({ block: "end" }); }, [entries]);
  const executeRef = useRef<(s: string) => Promise<void>>(async () => {});
  useEffect(() => {
    const run = new URLSearchParams(window.location.search).get("run");
    if (run && /^\d{1,2}$/.test(run)) { window.history.replaceState(null, "", "/console"); setTimeout(() => void executeRef.current(run), 150); }
  }, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      if (e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") { e.preventDefault(); inputRef.current?.focus(); }
      if (e.key === "l" && e.ctrlKey) { e.preventDefault(); clear(); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const push = useCallback((line: Line) => { const id = idRef.current++; setEntries((e) => [...e, { id, line }]); return id; }, []);
  const clear = useCallback(() => setEntries([]), []);
  const addFinding = useCallback((f: Finding) => setFindings((all) => [...all, f]), []);

  const runStream = useCallback(async (gen: AsyncGenerator<Line>) => {
    setRunning(true);
    let lastTableId: number | null = null;
    let lastKvId: number | null = null;
    try {
      for await (const line of gen) {
        if (line.kind === "finding") { addFinding(line.finding); push({ kind: "text", text: `[+] finding (${line.finding.severity}): ${line.finding.title}`, tone: line.finding.severity === "critical" || line.finding.severity === "high" ? "err" : line.finding.severity === "medium" ? "warn" : "info" }); continue; }
        if (line.kind === "table") {
          if (lastTableId !== null) { const id = lastTableId; setEntries((e) => e.map((x) => (x.id === id ? { ...x, line } : x))); continue; }
          lastTableId = push(line); continue;
        }
        if (line.kind === "kv") {
          if (lastKvId !== null) { const id = lastKvId; setEntries((e) => e.map((x) => (x.id === id ? { ...x, line } : x))); continue; }
          lastKvId = push(line); continue;
        }
        if (line.kind !== "text" || line.tone !== "dim") { lastTableId = null; lastKvId = null; }
        push(line);
      }
    } catch (err) {
      push({ kind: "text", text: `error: ${(err as Error).message}`, tone: "err" });
    } finally {
      setRunning(false);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [push, addFinding]);

  const execute = useCallback(async (raw: string) => {
    const text = raw.trim();
    if (pending) {
      const cmd = pending.command;
      setPending(null);
      push({ kind: "cmd", text: `${pending.label}: ${text}` });
      if (!text) { push({ kind: "text", text: "Cancelled.", tone: "dim" }); return; }
      const spec = findCommand(cmd);
      if (spec) await runStream(spec.run(text.split(/\s+/), { buffer: bufferRef.current, findings: findingsRef.current }));
      return;
    }
    push({ kind: "cmd", text });
    if (!text) return;
    setHistory((h) => [text, ...h.filter((x) => x !== text)].slice(0, 100));
    setHistIdx(-1);
    const [name, ...args] = text.split(/\s+/);
    const lower = name.toLowerCase();

    if (/^\d{1,2}$/.test(lower)) {
      const n = Number(lower);
      if (n === 0) { push({ kind: "text", text: "Exiting... just kidding, this is a browser. Close the tab when you are done.", tone: "dim" }); return; }
      const mod = byNumber(n);
      if (!mod) { push({ kind: "text", text: `No module ${n}. Valid choices are 1-27.`, tone: "err" }); return; }
      push({ kind: "head", text: `[${mod.n}] ${mod.name}` });
      push({ kind: "text", text: mod.blurb, tone: "dim" });
      if (!mod.command) {
        push({ kind: "text", text: `This module needs ${mod.tools.join(", ")} and raw sockets, so it only runs in the Python CLI (sudo ./QuantumLockScript.py). Not simulated here.`, tone: "warn" });
        return;
      }
      if (mod.prompt) { setPending({ label: mod.prompt, command: mod.command }); return; }
      await execute(mod.command);
      return;
    }

    switch (lower) {
      case "help":
      case "?":
        push({ kind: "head", text: "Commands" });
        push({ kind: "table", cols: ["Command", "What it does"], rows: [...COMMANDS.map((c) => [c.usage, c.blurb]), ["metrics", "Live system metrics with anomaly detection"], ["report", "Preview findings collected this session"], ["export json | txt", "Download the report"], ["modules", "List the 27 toolkit modules"], ["<n>", "Run module n from the CLI menu (1-27)"], ["buffer", "Show the input buffer (for authlog / firewall)"], ["sample authlog | firewall", "Load sample data into the buffer"], ["clear", "Clear the screen (Ctrl+L)"]] });
        push({ kind: "text", text: "Keys:  ↑/↓ history   Tab autocomplete   /  focus input   Ctrl+L clear", tone: "dim" });
        return;
      case "modules":
      case "menu":
        push({ kind: "head", text: "CyberSec Toolkit 2025 — Main Menu" });
        push({ kind: "table", cols: ["#", "Module", "Browser sim"], rows: MODULES.map((m) => [String(m.n), m.name, m.command ? `yes → ${m.command}` : "CLI only"]) });
        return;
      case "clear":
      case "cls":
        clear();
        return;
      case "history":
        history.slice().reverse().forEach((h, i) => push({ kind: "text", text: `${String(i + 1).padStart(4)}  ${h}`, tone: "dim" }));
        return;
      case "buffer":
        if (!buffer.trim()) push({ kind: "text", text: "Buffer is empty. Open the Session panel to paste a log, or run `sample authlog`.", tone: "dim" });
        else buffer.split("\n").slice(0, 40).forEach((l) => push({ kind: "text", text: l, tone: "dim" }));
        return;
      case "sample":
        if (args[0] === "authlog") { setBuffer(SAMPLE_AUTH_LOG); push({ kind: "text", text: "Sample auth.log loaded into buffer. Run `authlog`.", tone: "ok" }); }
        else if (args[0] === "firewall") { setBuffer(SAMPLE_FIREWALL); push({ kind: "text", text: "Sample iptables rules loaded into buffer. Run `firewall`.", tone: "ok" }); }
        else push({ kind: "text", text: "usage: sample authlog | sample firewall", tone: "warn" });
        return;
      case "metrics":
        push({ kind: "head", text: "System Metrics Monitor — localhost (simulated)" });
        push({ kind: "metrics" });
        return;
      case "report": {
        const counts = summarize(findings);
        push({ kind: "head", text: `SOC Dashboard — ${findings.length} finding(s) this session` });
        push({ kind: "kv", rows: SEV_ORDER.map((s) => [s, String(counts[s])]) });
        if (findings.length) push({ kind: "table", cols: ["Sev", "Module", "Target", "Finding"], rows: findings.slice(-25).reverse().map((f) => [f.severity, f.module, f.target, f.title]) });
        push({ kind: "text", text: "Use `export json` or `export txt` to download (the CLI writes a PDF).", tone: "dim" });
        return;
      }
      case "export":
        if (args[0] === "txt" || args[0] === "text") { download("quantum-lock-report.txt", reportText(findings), "text/plain"); push({ kind: "text", text: "Downloading quantum-lock-report.txt", tone: "ok" }); }
        else { download("quantum-lock-report.json", reportJson(findings), "application/json"); push({ kind: "text", text: "Downloading quantum-lock-report.json", tone: "ok" }); }
        return;
      case "reset":
        setFindings([]); push({ kind: "text", text: "Session findings cleared.", tone: "ok" });
        return;
      case "exit":
      case "quit":
        push({ kind: "text", text: "Select '0' to exit properly. (Or just close the tab.)", tone: "dim" });
        return;
    }
    const spec = findCommand(lower);
    if (!spec) { push({ kind: "text", text: `command not found: ${name}. Type \`help\`.`, tone: "err" }); return; }
    await runStream(spec.run(args, { buffer: bufferRef.current, findings: findingsRef.current }));
  }, [pending, push, runStream, clear, history, buffer, findings]);

  executeRef.current = execute;

  const onKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") { const v = input; setInput(""); void execute(v); }
    else if (e.key === "ArrowUp") { e.preventDefault(); const i = Math.min(histIdx + 1, history.length - 1); if (history[i] !== undefined) { setHistIdx(i); setInput(history[i]); } }
    else if (e.key === "ArrowDown") { e.preventDefault(); const i = histIdx - 1; if (i < 0) { setHistIdx(-1); setInput(""); } else { setHistIdx(i); setInput(history[i]); } }
    else if (e.key === "Tab") {
      e.preventDefault();
      const names = [...COMMANDS.map((c) => c.name), "help", "modules", "metrics", "report", "export", "clear", "sample", "buffer"];
      const hit = names.filter((n) => n.startsWith(input.toLowerCase()) && input.length > 0);
      if (hit.length === 1) setInput(hit[0] + " ");
      else if (hit.length > 1) push({ kind: "text", text: hit.join("   "), tone: "dim" });
    } else if (e.key === "c" && e.ctrlKey) { setPending(null); setInput(""); push({ kind: "text", text: "^C", tone: "dim" }); }
  };

  const counts = useMemo(() => summarize(findings), [findings]);
  const runModule = (n: number) => { setLeftOpen(false); void execute(String(n)); inputRef.current?.focus(); };

  return (
    <div className="flex h-[calc(100vh-56px)] overflow-hidden">
      {/* Left: modules */}
      <aside className={clsx("absolute inset-y-14 left-0 z-20 w-72 shrink-0 overflow-y-auto border-r border-line bg-bg-2 transition-transform lg:static lg:inset-auto lg:translate-x-0", leftOpen ? "translate-x-0" : "-translate-x-full")} aria-label="Toolkit modules">
        <div className="sticky top-0 border-b border-line bg-bg-2 px-4 py-3 text-[11px] font-medium uppercase tracking-[0.18em] text-fg-3">Main menu · 27 modules</div>
        {CATEGORIES.map((cat) => (
          <div key={cat} className="px-2 py-2">
            <div className="px-2 pb-1 text-[11px] uppercase tracking-wider text-fg-3">{cat}</div>
            {MODULES.filter((m) => m.category === cat).map((m) => (
              <button key={m.n} onClick={() => runModule(m.n)} disabled={running} title={m.blurb} className={clsx("focus-ring flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-[13px] transition-colors hover:bg-bg-3 disabled:opacity-50", m.command ? "text-fg" : "text-fg-3")}>
                <span className="w-6 shrink-0 font-mono text-xs text-green">{String(m.n).padStart(2, "0")}</span>
                <span className="truncate">{m.name}</span>
                {m.command ? <span className="ml-auto h-1.5 w-1.5 shrink-0 rounded-full bg-green" aria-label="simulated in browser" /> : <span className="ml-auto shrink-0 text-[10px] text-fg-3">CLI</span>}
              </button>
            ))}
          </div>
        ))}
      </aside>

      {/* Center: terminal */}
      <section className="relative flex min-w-0 flex-1 flex-col bg-bg" onClick={(e) => { if ((e.target as HTMLElement).closest("button,a,textarea")) return; if (window.getSelection()?.toString()) return; inputRef.current?.focus(); }}>
        <div className="flex items-center gap-2 border-b border-line px-3 py-2 text-xs text-fg-3">
          <button className="focus-ring rounded p-1 hover:bg-bg-3 lg:hidden" onClick={() => setLeftOpen((o) => !o)} aria-label="Toggle modules"><PanelLeft size={16} /></button>
          <span className="h-2.5 w-2.5 rounded-full bg-red/80" /><span className="h-2.5 w-2.5 rounded-full bg-amber/80" /><span className="h-2.5 w-2.5 rounded-full bg-green/80" />
          <span className="ml-2 font-mono">root@quantum-lock: ~/cybersec_output</span>
          <span className="ml-auto rounded border border-amber/40 bg-amber/10 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-amber">Simulation</span>
          <button className="focus-ring rounded p-1 hover:bg-bg-3 xl:hidden" onClick={() => setRightOpen((o) => !o)} aria-label="Toggle session panel"><PanelRight size={16} /></button>
        </div>
        <div className="scanlines relative flex-1 overflow-y-auto px-4 py-3 font-mono text-[13px] leading-relaxed">
          {entries.map((e) => <Row key={e.id} line={e.line} onFinding={addFinding} onDone={() => inputRef.current?.focus()} />)}
          <div className="line-in flex items-center gap-2">
            <span className={clsx("shrink-0", pending ? "text-amber" : "text-green")}>{pending ? `${pending.label} ›` : running ? "…" : "❯"}</span>
            <input ref={inputRef} value={input} onChange={(e) => setInput(e.target.value)} onKeyDown={onKeyDown} disabled={running} autoFocus autoComplete="off" autoCapitalize="off" spellCheck={false} aria-label="Console input" placeholder={pending ? "" : running ? "running…" : "type a command, `help`, or a module number"} className="min-w-0 flex-1 bg-transparent text-fg outline-none placeholder:text-fg-3 disabled:opacity-60" />
          </div>
          <div ref={endRef} />
        </div>
      </section>

      {/* Right: session */}
      <aside className={clsx("absolute inset-y-14 right-0 z-20 flex w-80 shrink-0 flex-col overflow-y-auto border-l border-line bg-bg-2 transition-transform xl:static xl:inset-auto xl:translate-x-0", rightOpen ? "translate-x-0" : "translate-x-full")} aria-label="Session">
        <div className="border-b border-line px-4 py-3 text-[11px] font-medium uppercase tracking-[0.18em] text-fg-3">Session report</div>
        <div className="grid grid-cols-5 gap-1 px-3 py-3">
          {SEV_ORDER.map((s) => (
            <div key={s} className="rounded border border-line bg-bg px-1 py-2 text-center">
              <div className={clsx("font-mono text-lg", s === "critical" ? "text-red" : s === "high" ? "text-amber" : s === "medium" ? "text-cyan" : "text-fg-2")}>{counts[s]}</div>
              <div className="text-[9px] uppercase tracking-wider text-fg-3">{s}</div>
            </div>
          ))}
        </div>
        <div className="flex gap-2 px-3 pb-3">
          <button onClick={() => { download("quantum-lock-report.json", reportJson(findings), "application/json"); }} className="focus-ring flex flex-1 items-center justify-center gap-1.5 rounded border border-line bg-bg px-2 py-1.5 text-xs text-fg hover:border-green hover:text-green"><FileJson size={14} /> JSON</button>
          <button onClick={() => { download("quantum-lock-report.txt", reportText(findings), "text/plain"); }} className="focus-ring flex flex-1 items-center justify-center gap-1.5 rounded border border-line bg-bg px-2 py-1.5 text-xs text-fg hover:border-green hover:text-green"><FileText size={14} /> Text</button>
          <button onClick={() => setFindings([])} className="focus-ring rounded border border-line bg-bg px-2 py-1.5 text-xs text-fg-2 hover:border-red hover:text-red" aria-label="Clear findings"><Trash2 size={14} /></button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto border-t border-line">
          {findings.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-fg-3"><Download size={18} className="mx-auto mb-2 opacity-50" />No findings yet. Run a scan and the toolkit will collect results here, exactly like the CLI&apos;s SQLite threat database.</div>
          ) : (
            findings.slice().reverse().map((f) => (
              <div key={f.id} className="border-b border-line/60 px-4 py-2.5">
                <div className="flex items-center gap-2 text-[11px]">
                  <span className={clsx("rounded px-1.5 py-0.5 font-mono uppercase", f.severity === "critical" ? "bg-red/15 text-red" : f.severity === "high" ? "bg-amber/15 text-amber" : f.severity === "medium" ? "bg-cyan/15 text-cyan" : "bg-bg-3 text-fg-2")}>{f.severity}</span>
                  <span className="truncate text-fg-3">{f.module}</span>
                </div>
                <div className="mt-1 text-[13px] text-fg">{f.title}</div>
                <div className="mt-0.5 font-mono text-[11px] text-fg-3">{f.target}</div>
              </div>
            ))
          )}
        </div>
        <div className="border-t border-line px-4 py-3">
          <label htmlFor="buffer" className="mb-1 block text-[11px] uppercase tracking-wider text-fg-3">Input buffer <span className="normal-case tracking-normal">· used by authlog, firewall</span></label>
          <textarea id="buffer" value={buffer} onChange={(e) => setBuffer(e.target.value)} rows={5} spellCheck={false} placeholder="Paste auth.log lines or iptables-save output…" className="focus-ring w-full resize-y rounded border border-line bg-bg p-2 font-mono text-[11px] text-fg placeholder:text-fg-3" />
          <div className="mt-1 flex gap-3 text-[11px] text-fg-3">
            <button className="hover:text-green" onClick={() => setBuffer(SAMPLE_AUTH_LOG)}>load sample auth.log</button>
            <button className="hover:text-green" onClick={() => setBuffer(SAMPLE_FIREWALL)}>load sample iptables</button>
          </div>
        </div>
      </aside>
      {(leftOpen || rightOpen) && <button aria-label="Close panels" className="absolute inset-0 z-10 bg-black/50 xl:hidden" onClick={() => { setLeftOpen(false); setRightOpen(false); }} />}
    </div>
  );
}

const TONE: Record<string, string> = { ok: "text-green", warn: "text-amber", err: "text-red", dim: "text-fg-3", info: "text-cyan", accent: "text-green glow-green" };

function Row({ line, onFinding, onDone }: { line: Line; onFinding: (f: Finding) => void; onDone: () => void }) {
  switch (line.kind) {
    case "cmd":
      return <div className="line-in mt-2 flex gap-2 text-fg"><span className="text-green">❯</span><span>{line.text}</span></div>;
    case "text":
      return <div className={clsx("line-in", line.tone === "accent" ? "overflow-hidden whitespace-pre" : "whitespace-pre-wrap break-words", TONE[line.tone ?? ""] ?? "text-fg")}>{line.text}</div>;
    case "head":
      return <div className="line-in mt-1 mb-1 border-l-2 border-green pl-2 font-semibold text-fg">{line.text}</div>;
    case "blank":
      return <div className="h-3" />;
    case "kv":
      return (
        <div className="line-in my-1 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-0.5">
          {line.rows.map(([k, v], i) => (<div key={i} className="contents"><span className="text-fg-3">{k}</span><span className="break-all text-fg">{v}</span></div>))}
        </div>
      );
    case "table":
      return (
        <div className="line-in my-1 overflow-x-auto">
          <table className="border-collapse text-[12.5px]">
            <thead><tr>{line.cols.map((c) => <th key={c} className="border-b border-line-2 px-2 py-1 text-left font-medium text-cyan">{c}</th>)}</tr></thead>
            <tbody>{line.rows.map((r, i) => <tr key={i} className="line-in">{r.map((c, j) => <td key={j} className={clsx("px-2 py-0.5 align-top", c === "open" || c === "most likely" ? "text-green" : /^(critical|high)$/.test(c) ? "text-red" : c === "medium" ? "text-amber" : "text-fg")}>{c}</td>)}</tr>)}</tbody>
          </table>
        </div>
      );
    case "bar": {
      const pct = Math.max(0, Math.min(100, (line.value / line.max) * 100));
      const col = line.tone === "err" ? "bg-red" : line.tone === "warn" ? "bg-amber" : "bg-green";
      return (
        <div className="line-in my-2 max-w-md">
          <div className="mb-1 text-fg">{line.label}</div>
          <div className="h-2 overflow-hidden rounded bg-bg-3"><div className={clsx("h-full rounded transition-[width] duration-700", col)} style={{ width: `${pct}%` }} /></div>
        </div>
      );
    }
    case "metrics":
      return <MetricsPanel onFinding={onFinding} onDone={onDone} />;
    default:
      return null;
  }
}
