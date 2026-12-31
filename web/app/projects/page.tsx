"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { deleteProject, getProjects, saveProject } from "@/lib/api";

type Project = { project_id:string; name:string; metadata:Record<string,unknown>; created_utc:string };

export default function ProjectsPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [name, setName] = useState("");
  const [scope, setScope] = useState(".");
  const [error, setError] = useState("");

  const load = async () => {
    try { setProjects((await getProjects()).projects); setError(""); }
    catch (caught) { setError(caught instanceof Error ? caught.message : "Projects unavailable"); }
  };

  useEffect(() => { const frame = window.requestAnimationFrame(() => { void load(); }); return () => window.cancelAnimationFrame(frame); }, []);

  const save = async () => {
    if (!name.trim()) { setError("Project name is required."); return; }
    const projectId = name.trim().toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"") || "project";
    try { await saveProject(projectId, name.trim(), scope.trim() || "."); await load(); setName(""); setError(""); }
    catch (caught) { setError(caught instanceof Error ? caught.message : "Save failed"); }
  };

  return (
    <main className="route-shell"><header className="route-header"><div><span className="eyebrow">SYSTEM / PROJECTS</span><h1>Projects</h1></div><Link href="/" className="secondary">← Overview</Link></header>{error && <div className="gate-lock"><span>PROJECT STATUS</span><b>{error}</b></div>}<div className="project-layout"><aside className="panel project-form"><span className="eyebrow">CREATE / UPDATE</span><label>Project name<input value={name} onChange={(event) => setName(event.target.value)} /></label><label>Repository scope<input value={scope} onChange={(event) => setScope(event.target.value)} /></label><button className="launch" onClick={() => void save()}>Save project</button></aside><section className="panel table-panel"><table><thead><tr><th>Project</th><th>Name</th><th>Scope</th><th>Created</th><th></th></tr></thead><tbody>{projects.map((project) => <tr key={project.project_id}><td>{project.project_id}</td><td>{project.name}</td><td>{String(project.metadata?.repository_scope ?? ".")}</td><td>{project.created_utc}</td><td><button className="table-link" onClick={() => void deleteProject(project.project_id).then(load).catch((caught) => setError(caught instanceof Error ? caught.message : "Delete failed"))}>Delete</button></td></tr>)}</tbody></table></section></div></main>
  );
}
