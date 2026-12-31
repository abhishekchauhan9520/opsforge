"use client";

import Link from "next/link";
import { useState } from "react";
import { compareMissions } from "@/lib/api";

export default function ComparePage() {
  const [left, setLeft] = useState("mission_1091973476");
  const [right, setRight] = useState("");
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState("");

  const run = async () => {
    if (!left.trim() || !right.trim()) { setError("Both mission IDs are required."); return; }
    try { setResult(await compareMissions(left.trim(), right.trim())); setError(""); }
    catch (caught) { setError(caught instanceof Error ? caught.message : "Comparison failed"); }
  };

  const comparison = result?.comparison as Record<string, Record<string, unknown>> | undefined;

  return (
    <main className="route-shell"><header className="route-header"><div><span className="eyebrow">INTELLIGENCE / MISSION COMPARE</span><h1>Mission Comparison</h1></div><Link href="/missions" className="secondary">← Missions</Link></header><div className="trace-controls"><label>Left mission<input value={left} onChange={(event) => setLeft(event.target.value)} /></label><label>Right mission<input value={right} onChange={(event) => setRight(event.target.value)} /></label><button className="secondary" onClick={() => void run()}>Compare</button></div>{error && <div className="gate-lock"><span>COMPARE STATUS</span><b>{error}</b></div>}{comparison ? <div className="gate-layout"><section className="panel"><span className="eyebrow">LIFECYCLE</span><h2>{String(comparison.lifecycle?.left ?? "—")}</h2><p>Right: {String(comparison.lifecycle?.right ?? "—")}</p></section><section className="panel"><span className="eyebrow">SPEND (₹)</span><h2>{Number(comparison.spend_inr?.left ?? 0).toFixed(4)}</h2><p>Right: ₹{Number(comparison.spend_inr?.right ?? 0).toFixed(4)}</p></section><section className="panel"><span className="eyebrow">FINDINGS / TRACE</span><h2>{String(comparison.findings?.left ?? 0)} / {String(comparison.trace_events?.left ?? 0)}</h2><p>Right: {String(comparison.findings?.right ?? 0)} / {String(comparison.trace_events?.right ?? 0)}</p></section></div> : <div className="panel empty-panel"><h2>Select two saved missions</h2><p>Comparison uses persisted JSON snapshots and never executes hosted providers.</p></div>}</main>
  );
}
