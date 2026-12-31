"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/form";
import { authFetch } from "@/lib/api";

type MissionJob = {
  mission_id: string;
  status: string;
  lifecycle_state: string;
  updated_utc: string;
  spend_inr?: number;
  trace_events?: number;
  findings?: number;
};

export default function MissionsPage() {
  const [missions, setMissions] = useState<MissionJob[]>([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState("all");

  const load = async () => {
    try {
      const resp = await authFetch("/api/missions");
      if (resp.ok) setMissions((await resp.json()).missions ?? []);
    } catch {
      /* offline */
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const filtered = missions.filter((m) => {
    const matchQuery = m.mission_id.toLowerCase().includes(query.toLowerCase());
    const matchStatus = statusFilter === "all" || m.status === statusFilter;
    return matchQuery && matchStatus;
  });

  const statuses = [...new Set(missions.map((m) => m.status))];

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Missions</h1>
          <p className="text-sm text-muted-foreground">Searchable mission history and status</p>
        </div>
        <div className="flex items-center gap-2">
          <Input placeholder="Search missions…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-64" />
          <Link href="/missions/new">
            <button className="bg-emerald-500 text-[#07110a] px-4 py-2 rounded-medium text-sm font-medium hover:bg-emerald-400">
              New mission
            </button>
          </Link>
        </div>
      </div>

      <div className="flex gap-2 overflow-x-auto pb-2">
        <button
          onClick={() => setStatusFilter("all")}
          className={`px-3 py-1.5 rounded-medium text-xs font-medium border transition-colors ${statusFilter === "all" ? "border-emerald-500 bg-emerald-500/10 text-emerald-500" : "border-[#202733] bg-[#0d1016] text-[#8d98a8] hover:bg-[#151a22]"}`}
        >
          All
        </button>
        {statuses.map((s) => (
          <button
            key={s}
            onClick={() => setStatusFilter(s)}
            className={`px-3 py-1.5 rounded-medium text-xs font-medium border transition-colors ${statusFilter === s ? "border-emerald-500 bg-emerald-500/10 text-emerald-500" : "border-[#202733] bg-[#0d1016] text-[#8d98a8] hover:bg-[#151a22]"}`}
          >
            {s}
          </button>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Mission registry</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="rounded-md border border-[#202733] bg-[#0d1016] overflow-hidden">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-[#202733]">
                  <th className="text-left px-4 py-3 text-xs font-medium text-muted-foreground">Mission</th>
                  <th className="text-left px-4 py-3 text-xs font-medium text-muted-foreground">Status</th>
                  <th className="text-left px-4 py-3 text-xs font-medium text-muted-foreground">Lifecycle</th>
                  <th className="text-left px-4 py-3 text-xs font-medium text-muted-foreground">Updated</th>
                  <th className="text-right px-4 py-3 text-xs font-medium text-muted-foreground">Spend</th>
                  <th className="text-center px-4 py-3 text-xs font-medium text-muted-foreground">Trace</th>
                  <th className="text-center px-4 py-3 text-xs font-medium text-muted-foreground">Findings</th>
                  <th className="text-right px-4 py-3 text-xs font-medium text-muted-foreground hidden lg:table-cell"></th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-8 text-center text-muted-foreground">Loading missions…</td>
                  </tr>
                ) : filtered.length ? (
                  filtered.map((m) => (
                    <tr key={m.mission_id} className="border-b border-[#202733] hover:bg-[#11151c]/50 transition-colors group">
                      <td className="px-4 py-3">
                        <Link href={`/missions/${m.mission_id}`} className="font-mono text-emerald-500 hover:underline">
                          {m.mission_id}
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <Badge variant={m.status === "running" ? "default" : m.status === "queued" ? "secondary" : "outline"}>
                          {m.status}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 text-[#8d98a8] font-mono">{m.lifecycle_state}</td>
                      <td className="px-4 py-3 text-[#8d98a8] font-mono">{new Date(m.updated_utc).toLocaleString()}</td>
                      <td className="px-4 py-3 text-right font-mono text-muted-foreground">₹{(m.spend_inr ?? 0).toFixed(4)}</td>
                      <td className="px-4 py-3 text-center text-[#8d98a8] font-mono">{m.trace_events ?? 0}</td>
                      <td className="px-4 py-3 text-center text-[#8d98a8] font-mono">{m.findings ?? 0}</td>
                      <td className="px-4 py-3 text-right">
                        <Link href={`/missions/${m.mission_id}`} className="text-xs text-[#65d8d0] hover:underline">
                          Open
                        </Link>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={8} className="px-4 py-8 text-center text-muted-foreground">
                      No missions match your filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
