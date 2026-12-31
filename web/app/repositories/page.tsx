"use client";

import Link from "next/link";
import { useState } from "react";

export default function RepositoriesPage() {
  const [roots, setRoots] = useState(() => {
    if (typeof window === "undefined") return "";
    const stored = window.localStorage.getItem("opsforge-repository-roots");
    if (!stored) return "";
    try {
      const parsed = JSON.parse(stored);
      return Array.isArray(parsed) ? parsed.join("\n") : "";
    } catch {
      return "";
    }
  });
  const [notice, setNotice] = useState("");

  const saveRoots = () => {
    const normalized = roots.split(/\r?\n/).map((root) => root.trim()).filter(Boolean);
    window.localStorage.setItem("opsforge-repository-roots", JSON.stringify(normalized));
    setNotice(`${normalized.length} repository scope(s) saved locally. Server allowlist remains authoritative.`);
  };

  return (
    <main className="route-shell">
      <header className="route-header"><div><span className="eyebrow">SYSTEM / MULTI-REPO</span><h1>Repository Scope</h1></div><Link href="/projects" className="secondary">← Projects</Link></header>
      <div className="panel project-form"><span className="eyebrow">DEPLOYMENT ALLOWLIST</span><label>Allowed repository roots<textarea className="repo-roots" value={roots} onChange={(event) => setRoots(event.target.value)} placeholder="One absolute repository path per line" /></label><p>Repository roots are validated by the server. Outside-scope paths fail closed.</p>{notice && <p className="amber">{notice}</p>}<button className="secondary" onClick={saveRoots}>Save local scope</button></div>
    </main>
  );
}
