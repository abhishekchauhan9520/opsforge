"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { API_BASE } from "@/lib/api";

type StreamEvent = { event_id: string; mission_id: string; event_type: string; sequence: number; payload: Record<string, unknown> };

export default function TracePage() {
  const [missionId, setMissionId] = useState("");
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [replay, setReplay] = useState(true);
  const [connected, setConnected] = useState(false);
  const [gap, setGap] = useState("");

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => {
      const params = new URLSearchParams(window.location.search);
      setMissionId(params.get("mission") ?? "mission_1091973476");
      setReplay(params.get("replay") !== "false");
    });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  useEffect(() => {
    if (!missionId) return;
    const frame = window.requestAnimationFrame(() => {
      setEvents([]);
      setConnected(false);
      setGap("");
    });
    const source = new EventSource(`${API_BASE}/api/missions/${encodeURIComponent(missionId)}/events${replay ? "?replay=true" : ""}`);
    source.onopen = () => setConnected(true);
    source.onmessage = (message) => {
      try {
        const event = JSON.parse(message.data) as StreamEvent;
        setEvents((current) => {
          const previous = current.at(-1)?.sequence ?? 0;
          if (previous > 0 && event.sequence > previous + 1) setGap(`Sequence gap: ${previous + 1}–${event.sequence - 1}`);
          else if (event.sequence > 0) setGap("");
          return [...current.filter((item) => item.event_id !== event.event_id).slice(-99), event];
        });
      } catch { /* ignore malformed stream frames */ }
    };
    source.onerror = () => setConnected(false);
    return () => {
      window.cancelAnimationFrame(frame);
      source.close();
    };
  }, [missionId, replay]);

  const selected = useMemo(() => events.at(-1), [events]);

  return (
    <main className="route-shell">
      <header className="route-header"><div><span className="eyebrow">OPERATIONS / LIVE TRACE</span><h1>Execution Trace</h1></div><Link href="/missions" className="secondary">← Missions</Link></header>
      <div className="trace-controls"><label>Mission<input value={missionId} onChange={(event) => setMissionId(event.target.value)} /></label><label><input type="checkbox" checked={replay} onChange={(event) => setReplay(event.target.checked)} /> Replay mode</label><span className={connected ? "stream-live" : "stream-off"}>{connected ? "● STREAM LIVE" : "○ STREAM CLOSED"}</span>{gap && <span className="stream-gap">⚠ {gap}</span>}</div>
      <div className="trace-layout">
        <section className="panel dag-panel"><div className="dag">
          {["Supervisor", "Architect", "Debugger", "Auditor", "Prism", "Clef", "Remediator", "Judge"].map((node, index) => (
            <article key={node} className={`dag-node ${index === Math.min(events.length, 7) ? "active" : ""}`}><span>{String(index + 1).padStart(2,"0")}</span><b>{node}</b></article>
          ))}
        </div></section>
        <aside className="panel inspector"><span className="eyebrow">EVENT INSPECTOR</span>{selected ? <><h2>{String(selected.payload.agent ?? selected.event_type)}</h2><pre>{JSON.stringify(selected.payload, null, 2)}</pre></> : <p>No events yet.</p>}</aside>
      </div>
    </main>
  );
}
