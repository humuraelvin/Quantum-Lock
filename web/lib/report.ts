import type { Finding, Severity } from "./types";

export const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export function summarize(findings: Finding[]) {
  const counts = Object.fromEntries(SEV_ORDER.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) counts[f.severity]++;
  return counts;
}

export function reportJson(findings: Finding[]) {
  return JSON.stringify(
    {
      tool: "Quantum Lock — CyberSec Toolkit 2025 (browser simulation)",
      generatedAt: new Date().toISOString(),
      summary: summarize(findings),
      findings,
      note: "All results are simulated client-side for demonstration. No real scanning was performed.",
    },
    null,
    2,
  );
}

export function reportText(findings: Finding[]) {
  const counts = summarize(findings);
  const lines = [
    "QUANTUM LOCK — CYBERSEC TOOLKIT 2025 REPORT",
    `Generated: ${new Date().toISOString()}`,
    "Mode: browser simulation (no real scanning performed)",
    "",
    "SUMMARY",
    ...SEV_ORDER.map((s) => `  ${s.padEnd(9)} ${counts[s]}`),
    "",
    "FINDINGS",
  ];
  if (!findings.length) lines.push("  (none)");
  findings.forEach((f, i) => {
    lines.push(`${String(i + 1).padStart(3)}. [${f.severity.toUpperCase()}] ${f.title}`);
    lines.push(`     module: ${f.module}   target: ${f.target}   at: ${f.at}`);
    lines.push(`     ${f.detail}`);
    lines.push("");
  });
  return lines.join("\n");
}

export function download(name: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
