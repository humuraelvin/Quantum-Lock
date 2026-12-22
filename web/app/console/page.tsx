import type { Metadata } from "next";
import Console from "@/components/Console";
import Nav from "@/components/Nav";

export const metadata: Metadata = { title: "Console — Quantum Lock", description: "Interactive browser simulation of the Quantum Lock cybersecurity toolkit." };

export default function ConsolePage() {
  return (
    <>
      <Nav active="console" />
      <Console />
    </>
  );
}
