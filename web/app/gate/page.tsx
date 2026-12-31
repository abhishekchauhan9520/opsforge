"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { getMissionSnapshot } from "@/lib/api";

export default function GatePage() {
  const [missionId, setMissionId] = useState("mission_1091973476");
  const [history, setHistory] = useState<Array<Record<string, unknown>>>([]);
  const [findings, setFindings] = useState<Array<Record<string, unknown>>>([]);
  const [error, setError] = useState("");

  const load = useCallback(async (id: string) => {
    setError("");
    try {
      const snapshot = await getMissionSnapshot(id);
      setHistory((snapshot.gate_history as Array<Record<string, unknown>>) ?? []);
      setFindings((snapshot.static_findings as Array<Record<string, unknown>>) ?? []);
    } catch (caught) { setError(caught instanceof Error ? caught.message : "Gate snapshot unavailable"); }
  }, []);

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => { void load(missionId); });
    return () => window.cancelAnimationFrame(frame);
  }, [load, missionId]);

  const latest = history.at(-1);
  return (
    <main className="route-shell">
      <header className="route-header"><div><span className="eyebrow">SECURITY / DUAL GATE</span><h1>Security Gate</h1></div><Link href="/trace" className="secondary">← Trace</Link></header>
      <div className="trace-controls"><label>Mission<input value={missionId} onChange={(event) => setMissionId(event.target.value)} /></label><button className="secondary" onClick={() => void load(missionId)}>Load gate</button></div>
      {error && <div className="gate-lock"><span>GATE STATUS</span><b>{error}</b></div>}
      {latest ? <div className="gate-layout"><section className="panel"><span className="eyebrow">PRISM</span><h2>{String(latest.decision ?? "—")}</h2><p>CRITICAL {String(latest.critical_count ?? 0)} · HIGH {String(latest.high_count ?? 0)}</p></section><section className="panel"><span className="eyebrow">CLEF</span><h2>{latest.clef_raw ? "CONSENSUS" : "TEXT-ONLY"}</h2><p>Models agree: {String(latest.models_agree ?? true)}</p></section><section className="panel"><span className="eyebrow">DETERMINISTIC FLOOR</span><h2>{findings.length} findings</h2><p>{String(latest.reasons ?? "No explicit reasons")}</p></section></div> : <div className="panel empty-panel"><h2>No gate history</h2><p>Run or load a mission with an auditor gate result.</p></div>}
    </main>
  );
}
