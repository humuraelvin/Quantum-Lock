import Link from "next/link";
import { Code2, ShieldCheck, Terminal } from "lucide-react";

export default function Nav({ active }: { active?: "home" | "console" }) {
  return (
    <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b border-line bg-bg/85 px-3 backdrop-blur sm:gap-4 sm:px-6">
      <Link href="/" className="focus-ring flex items-center gap-2 whitespace-nowrap rounded font-semibold tracking-tight text-fg">
        <ShieldCheck size={20} className="text-green" />
        Quantum Lock
        <span className="hidden rounded border border-line px-1.5 py-0.5 font-mono text-[10px] text-fg-3 sm:inline">v2025.1</span>
      </Link>
      <nav className="ml-auto flex items-center gap-1 text-sm">
        <Link href="/" className={`focus-ring hidden rounded px-3 py-1.5 sm:inline ${active === "home" ? "text-fg" : "text-fg-2 hover:text-fg"}`}>Overview</Link>
        <Link href="/#modules" className="focus-ring hidden rounded px-3 py-1.5 text-fg-2 hover:text-fg sm:inline">Modules</Link>
        <a href="https://github.com/humuraelvin/Quantum-Lock" target="_blank" rel="noreferrer" className="focus-ring flex items-center gap-1.5 rounded px-3 py-1.5 text-fg-2 hover:text-fg"><Code2 size={16} /><span className="hidden sm:inline">Source</span></a>
        <Link href="/console" className={`focus-ring ml-1 flex items-center gap-1.5 rounded-md border px-3 py-1.5 font-mono text-[13px] ${active === "console" ? "border-green bg-green/10 text-green" : "border-line-2 text-fg hover:border-green hover:text-green"}`}><Terminal size={15} /> Console</Link>
      </nav>
    </header>
  );
}
