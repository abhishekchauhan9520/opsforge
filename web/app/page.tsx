"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/form";
import { authFetch, submitMission, type MissionPayload } from "@/lib/api";
import { Plus } from "lucide-react";

export default function OverviewPage() {
  const [missions, setMissions] = useState<Array<{ mission_id: string; status: string; lifecycle_state: string; updated_utc: string; spend_inr?: number }>>([]);
  const [budget, setBudget] = useState<{ daily_spend_inr: number; daily_cap_inr: number; daily_remaining_inr: number }>({ daily_spend_inr: 0, daily_cap_inr: 50, daily_remaining_inr: 50 });
  const [approvalsCount, setApprovalsCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [objective, setObjective] = useState("");
  const [scope, setScope] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const load = async () => {
    try {
      const [hResp, mResp, aResp] = await Promise.all([authFetch("/api/health"), authFetch("/api/missions"), authFetch("/api/approvals")]);
      if (hResp.ok) {
        const h = await hResp.json();
        setBudget({ daily_spend_inr: h.daily_spend_inr ?? 0, daily_cap_inr: h.daily_cap_inr ?? 50, daily_remaining_inr: h.daily_cap_inr ? h.daily_cap_inr - (h.daily_spend_inr ?? 0) : 50 });
      }
      if (mResp.ok) setMissions((await mResp.json()).missions ?? []);
      if (aResp.ok) {
        const a = await aResp.json();
        setApprovalsCount((a.pending ?? []).length);
      }
    } catch {
      /* handle offline gracefully */
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, []);

  const queueMission = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!objective.trim()) return;
    setBusy(true);
    setError("");
    try {
      const missionId = `mission_${Date.now().toString(36)}`;
      const payload: MissionPayload = { mission_id: missionId, user_goal: objective.trim(), language: "English", cloud_target: "AWS", raw_input: scope.trim(), max_inr: 5.0, autonomy_level: "L2" };
      const job = await submitMission(payload);
      setMissions((prev) => [job, ...prev]);
      setObjective("");
      setScope("");
      await load();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Mission submission failed");
    } finally {
      setBusy(false);
    }
  };

  const pct = budget.daily_cap_inr > 0 ? Math.min(100, (budget.daily_spend_inr / budget.daily_cap_inr) * 100) : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Portfolio Overview</h1>
          <p className="text-sm text-muted-foreground">Mission health, budget, and outstanding approvals</p>
        </div>
        <div className="flex items-center gap-2">
          <Input placeholder="Search missions…" className="w-64" />
          <Link href="/missions/new" className="flex items-center gap-2">
            <button className="bg-emerald-500 text-[#07110a] px-4 py-2 rounded-medium text-sm font-medium hover:bg-emerald-400">
              <Plus className="w-4 h-4" /> New mission
            </button>
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Active missions</CardTitle>
            <CardDescription>{missions.length}</CardDescription>
          </CardHeader>
          <CardFooter>
            <Badge variant={missions.some((m) => m.status === "running") ? "default" : "secondary"}>
              {missions.filter((m) => m.status === "running").length} running
            </Badge>
          </CardFooter>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Pending approvals</CardTitle>
            <CardDescription>{approvalsCount}</CardDescription>
          </CardHeader>
          <CardFooter>
            <Link href="/approvals" className="text-sm text-emerald-500 hover:underline">
              {approvalsCount > 0 ? "Requires decision" : "All clear"}
            </Link>
          </CardFooter>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Daily spend</CardTitle>
            <CardDescription>₹{budget.daily_spend_inr.toFixed(4)}</CardDescription>
          </CardHeader>
          <CardFooter className="flex items-center justify-between">
            <span className="text-xs text-muted-foreground">of ₹{budget.daily_cap_inr.toFixed(2)} cap</span>
            <div className="w-full h-1.5 rounded-full bg-[#151a22]">
              <div className={`h-full rounded-full bg-emerald-500 transition-all duration-500`} style={{ width: `${pct}%` }} />
            </div>
          </CardFooter>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">System status</CardTitle>
            <CardDescription>Operational</CardDescription>
          </CardHeader>
          <CardFooter>
            <Badge variant="default">All systems nominal</Badge>
          </CardFooter>
        </Card>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/10 p-4 text-destructive text-sm">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Recent missions</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="rounded-md border border-[#202733] bg-[#0d1016] overflow-hidden">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-[#202733]">
                    <th className="text-left px-4 py-3 text-xs font-medium text-muted-foreground">Mission</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-muted-foreground">Status</th>
                    <th className="text-left px-4 py-3 text-xs font-medium text-muted-foreground">Lifecycle</th>
                    <th className="text-right px-4 py-3 text-xs font-medium text-muted-foreground">Spend</th>
                  </tr>
                </thead>
                <tbody>
                  {missions.length ? (
                    missions.slice(0, 8).map((m) => (
                      <tr key={m.mission_id} className="border-b border-[#202733] hover:bg-[#11151c]/50 transition-colors">
                        <td className="px-4 py-3">
                          <Link href={`/missions/${m.mission_id}`} className="text-emerald-500 hover:underline font-mono">
                            {m.mission_id}
                          </Link>
                        </td>
                        <td className="px-4 py-3">
                          <Badge variant={m.status === "running" ? "default" : m.status === "queued" ? "secondary" : "outline"}>
                            {m.status}
                          </Badge>
                        </td>
                        <td className="px-4 py-3 text-[#8d98a8] font-mono">{m.lifecycle_state}</td>
                        <td className="px-4 py-3 text-right font-mono text-muted-foreground">₹{(m.spend_inr ?? 0).toFixed(4)}</td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={4} className="px-4 py-8 text-center text-muted-foreground">
                        No missions yet. Create your first mission to get started.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Quick actions</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <Link href="/missions/new" className="block w-full text-left px-4 py-3 rounded-medium border border-[#202733] bg-[#0d1016] hover:bg-[#151a22] transition-colors">
              <span className="text-sm font-medium">Guided mission setup</span>
              <span className="ml-auto text-xs text-muted-foreground">4-step wizard</span>
            </Link>
            <Link href="/repositories" className="block w-full text-left px-4 py-3 rounded-medium border border-[#202733] bg-[#0d1016] hover:bg-[#151a22] transition-colors">
              <span className="text-sm font-medium">Connect repository</span>
              <span className="ml-auto text-xs text-muted-foreground">Public or private</span>
            </Link>
            <Link href="/approvals" className="block w-full text-left px-4 py-3 rounded-medium border border-[#202733] bg-[#0d1016] hover:bg-[#151a22] transition-colors">
              <span className="text-sm font-medium">Review approvals</span>
              <span className="ml-auto text-xs text-muted-foreground">{approvalsCount} pending</span>
            </Link>
            <Link href="/findings" className="block w-full text-left px-4 py-3 rounded-medium border border-[#202733] bg-[#0d1016] hover:bg-[#151a22] transition-colors">
              <span className="text-sm font-medium">Review findings</span>
              <span className="ml-auto text-xs text-muted-foreground">Security &amp; reliability</span>
            </Link>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
