"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { searchMemory } from "@/lib/api";

export default function MemoryPage() {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<Array<Record<string, unknown>>>([]);
  const [error, setError] = useState("");

  const load = async (text: string) => {
    try { const result = await searchMemory(text); setResults(result.results); setError(""); }
    catch (caught) { setError(caught instanceof Error ? caught.message : "Memory unavailable"); }
  };

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => { void load(""); });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  return (
    <main className="route-shell">
      <header className="route-header"><div><span className="eyebrow">INTELLIGENCE / MEMORY</span><h1>Incident Memory</h1></div><Link href="/" className="secondary">← Overview</Link></header>
      <div className="memory-layout"><div className="panel memory-search"><span className="eyebrow">SEMANTIC SEARCH</span><input value={query} onChange={(event) => setQuery(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter") void load(query); }} placeholder="Search incidents, resources, or root causes" /><button className="secondary memory-button" onClick={() => void load(query)}>Search memory</button><p>Searches remain redacted and project-scoped.</p>{error && <p className="amber">{error}</p>}</div><div className="memory-results">{results.length ? results.map((record, index) => <article className="panel memory-card" key={String(record.mission_id ?? index)}><span className="eyebrow">{String(record.mission_id ?? "INCIDENT")}{record.score ? ` / SCORE ${Number(record.score).toFixed(2)}` : ""}</span><h2>{String(record.affected_resource ?? "unknown resource")}</h2><p>{String(record.root_cause ?? record.summary_text ?? "No root-cause summary")}</p></article>) : <div className="panel empty-panel"><h2>No indexed incidents</h2><p>Structured redacted RCA output will populate memory after completed missions.</p></div>}</div></div>
    </main>
  );
}
