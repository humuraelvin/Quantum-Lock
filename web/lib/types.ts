export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Finding {
  id: string;
  module: string;
  target: string;
  severity: Severity;
  title: string;
  detail: string;
  at: string;
}

export type Line =
  | { kind: "cmd"; text: string }
  | { kind: "text"; text: string; tone?: "ok" | "warn" | "err" | "dim" | "info" | "accent" }
  | { kind: "head"; text: string }
  | { kind: "table"; cols: string[]; rows: string[][] }
  | { kind: "kv"; rows: [string, string][] }
  | { kind: "bar"; label: string; value: number; max: number; tone?: "ok" | "warn" | "err" }
  | { kind: "finding"; finding: Finding }
  | { kind: "metrics" }
  | { kind: "blank" };

export interface SimContext {
  buffer: string;
  findings: Finding[];
}

export type Sim = (args: string[], ctx: SimContext) => AsyncGenerator<Line, void, void>;
