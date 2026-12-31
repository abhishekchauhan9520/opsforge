"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { getProviders, pingProvider } from "@/lib/api";

export default function ProvidersPage() {
  const [providers, setProviders] = useState<Array<Record<string, unknown>>>([]);
  const [error, setError] = useState("");
  const [ping, setPing] = useState("");

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => {
      void getProviders().then((result) => setProviders(result.providers)).catch((caught: unknown) => setError(caught instanceof Error ? caught.message : "Provider status unavailable"));
    });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  return (
    <main className="route-shell">
      <header className="route-header"><div><span className="eyebrow">SYSTEM / PROVIDERS</span><h1>Provider Controls</h1></div><Link href="/" className="secondary">← Overview</Link></header>
      {error && <div className="gate-lock"><span>PROVIDER STATUS</span><b>{error}</b></div>}
      {ping && <div className="gate-lock"><span>PING RESULT</span><b>{ping}</b></div>}
      <div className="provider-grid">{providers.map((provider) => <article className="panel provider-card" key={String(provider.name)}><div className="provider-head"><span className="eyebrow">{String(provider.health_status).toUpperCase()}</span><b>{String(provider.name)}</b></div><p>Model: {String(provider.model || "—")}</p><p>Privacy: {String(provider.privacy_classification)}</p><p>Cost: {String(provider.cost_category)}</p><div className="capabilities">{((provider.capabilities as string[]) ?? []).map((capability) => <span key={capability}>{capability}</span>)}</div><button className="secondary provider-ping" onClick={() => void pingProvider(String(provider.name)).then((result) => setPing(JSON.stringify(result))).catch((caught: unknown) => setPing(caught instanceof Error ? caught.message : "Ping failed"))}>Ping provider</button></article>)}</div>
    </main>
  );
}
