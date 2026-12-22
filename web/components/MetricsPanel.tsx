"use client";

import { useEffect, useRef, useState } from "react";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Finding } from "@/lib/types";

interface Sample { t: number; cpu: number; mem: number; net: number }

const DURATION = 24; // seconds

export default function MetricsPanel({ onFinding, onDone }: { onFinding: (f: Finding) => void; onDone: () => void }) {
  const [data, setData] = useState<Sample[]>([]);
  const [anomalies, setAnomalies] = useState<string[]>([]);
  const [running, setRunning] = useState(true);
  const tick = useRef(0);
  const stop = useRef(false);

  useEffect(() => {
    let cpu = 18, mem = 41, net = 120;
    const spikeAt = 9 + Math.floor(Math.random() * 8);
    const hist: number[] = [];
    const id = setInterval(() => {
      if (stop.current) return;
      tick.current++;
      cpu = Math.max(3, Math.min(99, cpu + (Math.random() - 0.5) * 8));
      mem = Math.max(20, Math.min(95, mem + (Math.random() - 0.48) * 1.5));
      net = Math.max(10, net + (Math.random() - 0.5) * 60);
      if (tick.current >= spikeAt && tick.current < spikeAt + 3) { cpu = 88 + Math.random() * 10; net = 1400 + Math.random() * 500; }
      const s: Sample = { t: tick.current, cpu: Math.round(cpu), mem: Math.round(mem), net: Math.round(net) };
      // z-score anomaly detection over the trailing window, like the CLI's detect_anomaly()
      if (hist.length >= 5) {
        const mean = hist.reduce((a, b) => a + b, 0) / hist.length;
        const sd = Math.sqrt(hist.reduce((a, b) => a + (b - mean) ** 2, 0) / hist.length) || 1;
        const z = (s.cpu - mean) / sd;
        if (z > 2.5) {
          const msg = `t+${s.t}s  CPU ${s.cpu}% is ${z.toFixed(1)}σ above the trailing mean (${mean.toFixed(0)}%) — net ${s.net} KB/s`;
          setAnomalies((a) => (a.length < 3 ? [...a, msg] : a));
          if (tick.current === spikeAt) onFinding({ id: `m-${Date.now()}`, module: "System Metrics Monitor", target: "localhost", severity: "medium", title: `CPU anomaly: ${s.cpu}% (${z.toFixed(1)}σ)`, detail: `Correlated network burst of ${s.net} KB/s; possible crypto-miner or exfiltration`, at: new Date().toISOString() });
        }
      }
      hist.push(s.cpu);
      if (hist.length > 10) hist.shift();
      setData((d) => [...d.slice(-40), s]);
      if (tick.current >= DURATION) { clearInterval(id); setRunning(false); onDone(); }
    }, 600);
    return () => { clearInterval(id); stop.current = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const last = data[data.length - 1];
  return (
    <div className="my-2 rounded-md border border-line bg-bg-2/70 p-3">
      <div className="mb-2 flex flex-wrap items-center gap-x-5 gap-y-1 text-xs">
        <span className={running ? "text-green" : "text-fg-3"}>{running ? "● live" : "○ finished"}</span>
        <span className="text-fg-2">CPU <b className="text-fg">{last?.cpu ?? 0}%</b></span>
        <span className="text-fg-2">MEM <b className="text-fg">{last?.mem ?? 0}%</b></span>
        <span className="text-fg-2">NET <b className="text-fg">{last?.net ?? 0} KB/s</b></span>
        <span className="text-fg-3">window {DURATION}s</span>
      </div>
      <div className="h-36">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -24 }}>
            <defs>
              <linearGradient id="cpu" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#5cf08c" stopOpacity={0.5} /><stop offset="100%" stopColor="#5cf08c" stopOpacity={0} /></linearGradient>
              <linearGradient id="mem" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#62d6ff" stopOpacity={0.35} /><stop offset="100%" stopColor="#62d6ff" stopOpacity={0} /></linearGradient>
            </defs>
            <XAxis dataKey="t" tick={{ fill: "#5b6878", fontSize: 10 }} axisLine={false} tickLine={false} />
            <YAxis domain={[0, 100]} tick={{ fill: "#5b6878", fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip contentStyle={{ background: "#0b1017", border: "1px solid #27344a", borderRadius: 6, fontSize: 12 }} labelFormatter={(v) => `t+${v}s`} />
            <Area type="monotone" dataKey="cpu" stroke="#5cf08c" fill="url(#cpu)" strokeWidth={1.5} isAnimationActive={false} />
            <Area type="monotone" dataKey="mem" stroke="#62d6ff" fill="url(#mem)" strokeWidth={1.5} isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
      {anomalies.map((a) => (
        <div key={a} className="mt-1 text-xs text-amber">ANOMALY  {a}</div>
      ))}
    </div>
  );
}
