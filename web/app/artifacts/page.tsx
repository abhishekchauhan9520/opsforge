"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { getMissionArtifacts } from "@/lib/api";

export default function ArtifactsPage() {
  const [missionId, setMissionId] = useState("mission_1091973476");
  const [artifacts, setArtifacts] = useState<Record<string,string>>({});
  const [diffs, setDiffs] = useState<Array<Record<string,unknown>>>([]);
  const [selected, setSelected] = useState("");
  const [error, setError] = useState("");

  const load = async (id: string) => {
    setError("");
    try {
      const result = await getMissionArtifacts(id);
      setArtifacts(result.artifacts); setDiffs(result.diffs);
      const first = Object.keys(result.artifacts)[0] ?? "";
      setSelected(first);
    } catch (caught) { setError(caught instanceof Error ? caught.message : "Artifacts unavailable"); setArtifacts({}); setDiffs([]); }
  };

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => { void load(missionId); });
    return () => window.cancelAnimationFrame(frame);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const matchingDiff = diffs.find((diff) => diff.file === selected);

  return (
    <main className="route-shell">
      <header className="route-header"><div><span className="eyebrow">DELIVERY / ARTIFACTS & DIFFS</span><h1>Artifact Inspector</h1></div><Link href="/missions" className="secondary">← Missions</Link></header>
      <div className="trace-controls"><label>Mission<input value={missionId} onChange={(event) => setMissionId(event.target.value)} /></label><button className="secondary" onClick={() => void load(missionId)}>Load snapshot</button></div>
      {error && <div className="gate-lock"><span>ARTIFACT STATUS</span><b>{error}</b></div>}
      <div className="diff-layout"><aside className="panel artifact-list"><span className="eyebrow">ARTIFACTS</span>{Object.keys(artifacts).length ? Object.keys(artifacts).sort().map((name) => <button key={name} className={selected === name ? "active" : ""} onClick={() => setSelected(name)}>{name}</button>) : <p>No artifacts loaded</p>}</aside><section className="panel diff-view"><span className="eyebrow">{selected || "NO FILE SELECTED"}</span>{selected && <><h2>Unified diff</h2><pre>{matchingDiff ? String(matchingDiff.diff ?? "") : "No diff recorded for this artifact."}</pre><h2>Final artifact</h2><pre>{artifacts[selected] ?? ""}</pre></>}</section></div>
    </main>
  );
}
