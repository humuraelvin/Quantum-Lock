import Link from "next/link";
import { ArrowRight, Boxes, Cpu, Database, FileBarChart, Lock, Network, Radar, ShieldAlert, Terminal } from "lucide-react";
import Nav from "@/components/Nav";
import HeroTerminal from "@/components/HeroTerminal";
import { CATEGORIES, MODULES } from "@/lib/modules";

const CAT_ICON = { Network: Network, System: Cpu, "Threat Intel": Radar, "Malware & Forensics": Database, "Web & Crypto": Lock, Offensive: ShieldAlert } as const;

const FLOW = [
  { icon: Terminal, title: "Numbered menu", body: "A Rich-powered TUI lists all 27 modules. You pick a number, the toolkit prompts for a target, path or interface." },
  { icon: Boxes, title: "Orchestrated tools", body: "Each module wraps battle-tested binaries (nmap, masscan, tcpdump, radare2, volatility3) and Python libraries (scapy, yara, pefile)." },
  { icon: Database, title: "Threat database", body: "Findings, honeypot hits and alerts land in SQLite, feeding the SOC dashboard and GeoIP threat map." },
  { icon: FileBarChart, title: "Reports", body: "Every run writes to a timestamped cybersec_output folder: logs, matplotlib charts and a ReportLab PDF." },
];

export default function Home() {
  const simulated = MODULES.filter((m) => m.command).length;
  return (
    <>
      <Nav active="home" />
      <main>
        {/* Hero */}
        <section className="relative overflow-hidden">
          <div className="grid-bg pointer-events-none absolute inset-0" />
          <div className="pointer-events-none absolute -top-40 left-1/2 h-[520px] w-[820px] -translate-x-1/2 rounded-full bg-green/10 blur-[120px]" />
          <div className="relative mx-auto grid max-w-6xl gap-12 px-6 pb-20 pt-16 lg:grid-cols-[1.05fr_1fr] lg:items-center lg:pt-24">
            <div>
              <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-line-2 bg-bg-2 px-3 py-1 font-mono text-[11px] text-fg-2">
                <span className="h-1.5 w-1.5 rounded-full bg-green" /> ThinkCyber Project Competition 2025 · Rwanda Coding Academy
              </div>
              <h1 className="text-5xl font-semibold leading-[1.02] tracking-tight text-fg sm:text-6xl">
                Twenty-seven security tools.<br />
                <span className="glow-green text-green">One terminal.</span>
              </h1>
              <p className="mt-6 max-w-xl text-lg leading-relaxed text-fg-2">
                Quantum Lock is a Python cybersecurity toolkit that bundles network scanning, log forensics, malware analysis, OSINT, threat mapping and PDF reporting behind a single numbered menu. This site lets you drive {simulated} of its modules as a safe, client-side simulation.
              </p>
              <div className="mt-8 flex flex-wrap items-center gap-3">
                <Link href="/console" className="focus-ring inline-flex items-center gap-2 rounded-md bg-green px-5 py-3 font-medium text-bg transition hover:bg-green-2">
                  <Terminal size={18} /> Open the console <ArrowRight size={16} />
                </Link>
                <a href="https://github.com/humuraelvin/Quantum-Lock" target="_blank" rel="noreferrer" className="focus-ring inline-flex items-center gap-2 rounded-md border border-line-2 px-5 py-3 font-medium text-fg transition hover:border-fg-3">
                  Read the Python source
                </a>
              </div>
              <dl className="mt-10 grid max-w-md grid-cols-3 gap-6 border-t border-line pt-6">
                {[["27", "modules"], ["1.6k", "lines of Python"], ["6", "security domains"]].map(([v, l]) => (
                  <div key={l}><dt className="font-mono text-2xl text-fg">{v}</dt><dd className="text-xs uppercase tracking-wider text-fg-3">{l}</dd></div>
                ))}
              </dl>
            </div>
            <HeroTerminal />
          </div>
        </section>

        {/* Simulation notice */}
        <section className="border-y border-line bg-bg-2">
          <div className="mx-auto flex max-w-6xl flex-col gap-3 px-6 py-5 text-sm text-fg-2 sm:flex-row sm:items-center">
            <span className="shrink-0 rounded border border-amber/40 bg-amber/10 px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider text-amber">Simulation</span>
            <p>The web console never sends a packet. Scans, DNS answers, certificates and reputation data are generated deterministically from your input so the same target always produces the same result. Hashing, password entropy, subnet maths, log and firewall parsing are real and run in your browser. For live scanning, run the CLI as root on a network you are authorised to test.</p>
          </div>
        </section>

        {/* How it works */}
        <section className="mx-auto max-w-6xl px-6 py-20">
          <h2 className="text-sm font-medium uppercase tracking-[0.2em] text-fg-3">How the toolkit works</h2>
          <div className="mt-8 grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
            {FLOW.map((f, i) => (
              <div key={f.title} className="rounded-lg border border-line bg-bg-2 p-5">
                <div className="flex items-center justify-between"><f.icon size={20} className="text-green" /><span className="font-mono text-xs text-fg-3">0{i + 1}</span></div>
                <h3 className="mt-4 font-medium text-fg">{f.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-fg-2">{f.body}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Modules */}
        <section id="modules" className="border-t border-line bg-bg-2/50">
          <div className="mx-auto max-w-6xl px-6 py-20">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <h2 className="text-sm font-medium uppercase tracking-[0.2em] text-fg-3">Main menu</h2>
                <p className="mt-2 max-w-xl text-2xl font-semibold tracking-tight text-fg">Every module from <code className="font-mono text-green">QuantumLockScript.py</code>, grouped by domain.</p>
              </div>
              <div className="flex items-center gap-4 text-xs text-fg-3"><span className="flex items-center gap-1.5"><span className="h-1.5 w-1.5 rounded-full bg-green" /> simulated in the console</span><span className="flex items-center gap-1.5"><span className="h-1.5 w-1.5 rounded-full bg-fg-3" /> CLI only (needs raw sockets / root)</span></div>
            </div>
            <div className="mt-10 grid gap-8 md:grid-cols-2 lg:grid-cols-3">
              {CATEGORIES.map((cat) => {
                const Icon = CAT_ICON[cat];
                return (
                  <div key={cat}>
                    <div className="mb-3 flex items-center gap-2 text-fg"><Icon size={16} className="text-green" /><span className="font-medium">{cat}</span></div>
                    <ul className="divide-y divide-line rounded-lg border border-line bg-bg">
                      {MODULES.filter((m) => m.category === cat).map((m) => (
                        <li key={m.n}>
                          <Link href={m.command ? `/console?run=${m.n}` : "/console"} className="focus-ring group flex gap-3 rounded px-3 py-2.5 transition hover:bg-bg-3">
                            <span className="mt-0.5 w-6 shrink-0 font-mono text-xs text-green">{String(m.n).padStart(2, "0")}</span>
                            <span className="min-w-0 flex-1">
                              <span className="flex items-center gap-2 text-sm text-fg">{m.name}<span className={`h-1.5 w-1.5 rounded-full ${m.command ? "bg-green" : "bg-fg-3"}`} /></span>
                              <span className="mt-0.5 block text-xs leading-relaxed text-fg-2">{m.blurb}</span>
                              <span className="mt-1 block font-mono text-[10px] text-fg-3">{m.tools.join(" · ")}</span>
                            </span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Run locally */}
        <section className="mx-auto max-w-6xl px-6 py-20">
          <div className="grid gap-10 lg:grid-cols-2">
            <div>
              <h2 className="text-sm font-medium uppercase tracking-[0.2em] text-fg-3">Run the real thing</h2>
              <p className="mt-2 text-2xl font-semibold tracking-tight text-fg">Built for Linux, needs root.</p>
              <p className="mt-4 text-fg-2">The CLI shells out to nmap, masscan, hydra, hping3, aircrack-ng, tcpdump, radare2 and volatility. Use it only on systems you own or are explicitly authorised to assess.</p>
            </div>
            <pre className="overflow-x-auto rounded-lg border border-line bg-bg-2 p-5 font-mono text-[12.5px] leading-relaxed text-fg-2"><code>{`git clone https://github.com/humuraelvin/Quantum-Lock.git
cd Quantum-Lock
sudo apt-get install -y nmap masscan hping3 tcpdump radare2 tor
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
sudo ./QuantumLockScript.py        # pick a module 1-27`}</code></pre>
          </div>
        </section>
      </main>
      <footer className="border-t border-line">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-6 py-8 text-xs text-fg-3 sm:flex-row sm:items-center sm:justify-between">
          <span>Quantum Lock · CyberSec Toolkit 2025 — Enhanced Edition · Elvin Humura</span>
          <span>Educational use only. The web demo performs no real scanning.</span>
        </div>
      </footer>
    </>
  );
}
