"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { getMissionSnapshot } from "@/lib/api";

export default function RunbookPage() {
  const [missionId, setMissionId] = useState("mission_1091973476");
  const [runbook, setRunbook] = useState("");
  const [rca, setRca] = useState<Record<string, unknown>>({});
  const [error, setError] = useState("");

  const load = useCallback(async (id: string) => {
    setError("");
    try {
      const snapshot = await getMissionSnapshot(id);
      setRunbook(String(snapshot.runbook ?? ""));
      setRca((snapshot.rca as Record<string, unknown>) ?? {});
    } catch (caught) { setError(caught instanceof Error ? caught.message : "Runbook unavailable"); }
  }, []);

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => { void load(missionId); });
    return () => window.cancelAnimationFrame(frame);
  }, [load, missionId]);

  return (
    <main className="route-shell">
      <header className="route-header"><div><span className="eyebrow">DELIVERY / RCA &amp; RUNBOOK</span><h1>Runbook Studio</h1></div><Link href="/artifacts" className="secondary">← Artifacts</Link></header>
      <div className="trace-controls"><label>Mission<input value={missionId} onChange={(event) => setMissionId(event.target.value)} /></label><button className="secondary" onClick={() => void load(missionId)}>Load runbook</button></div>
      {error && <div className="gate-lock"><span>RUNBOOK STATUS</span><b>{error}</b></div>}
      <div className="runbook-layout"><aside className="panel"><span className="eyebrow">ROOT CAUSE</span><h2>{String(rca.affected_resource ?? "No RCA generated")}</h2><p>{String(rca.root_cause ?? "")}</p></aside><article className="panel runbook-view"><pre>{runbook || "No runbook generated yet."}</pre></article></div>
    </main>
  );
}
