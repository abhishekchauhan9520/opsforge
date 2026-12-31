"use client";

import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Textarea } from "@/components/ui/form";
import { authFetch, decideApproval } from "@/lib/api";
import { AlertTriangle, Clock, ShieldCheck, X } from "lucide-react";

type Approval = {
  request_id: string;
  mission_id: string;
  operation: string;
  scope: string[];
  autonomy_level: string;
  risk_class: string;
  impact: string;
  validation_evidence: string[];
  status: string;
  created_utc: string;
};

export default function ApprovalsPage() {
  const [pending, setPending] = useState<Approval[]>([]);
  const [recent, setRecent] = useState<Array<Approval & { decided_utc?: string; decision_reason?: string }>>([]);
  const [loading, setLoading] = useState(true);
  const [deciding, setDeciding] = useState<Record<string, boolean>>({});
  const [reasons, setReasons] = useState<Record<string, string>>({});

  const load = async () => {
    try {
      const resp = await authFetch("/api/approvals");
      if (resp.ok) {
        const data = await resp.json();
        setPending(data.pending ?? []);
        setRecent(
          (data.recent ?? []).map((a: any) => ({
            ...a,
            scope: typeof a.scope === "string" ? JSON.parse(a.scope) : a.scope,
          }))
        );
      }
    } catch {
      /* offline */
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const decide = async (requestId: string, decision: "approved" | "rejected") => {
    setDeciding((prev) => ({ ...prev, [requestId]: true }));
    try {
      await decideApproval(requestId, decision, reasons[requestId] ?? "");
      await load();
    } catch {
      alert("Decision failed");
    } finally {
      setDeciding((prev) => {
        const { [requestId]: _, ...rest } = prev;
        return rest;
      });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Human approvals</h1>
          <p className="text-sm text-muted-foreground">Review queue for high blast-radius actions</p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Pending decisions</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="p-8 text-center text-muted-foreground">Loading approvals…</div>
          ) : pending.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
              <Clock className="w-8 h-8 text-[#8d98a8] mb-3" />
              <p>No decisions pending</p>
            </div>
          ) : (
            <div className="space-y-4">
              {pending.map((a) => (
                <Card key={a.request_id} className="border-[#202733] bg-[#0d1016]">
                  <CardContent className="p-4">
                    <div className="flex items-start justify-between gap-4 mb-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-mono">{a.request_id}</span>
                          <Badge
                            variant={a.risk_class === "high" || a.risk_class === "critical" ? "destructive" : "secondary"}
                          >
                            {a.risk_class}
                          </Badge>
                        </div>
                        <div className="text-sm font-medium mt-1">{a.operation}</div>
                        <div className="text-xs text-muted-foreground mt-1">
                          Mission: {a.mission_id}
                        </div>
                      </div>
                      <div className="text-right">
                        <div className="text-xs text-[#8d98a8] font-mono">
                          {new Date(a.created_utc).toLocaleString()}
                        </div>
                        <div className="text-xs font-mono">{a.autonomy_level}</div>
                      </div>
                    </div>
                    <div className="space-y-2 mb-4">
                      <div className="flex items-start gap-2">
                        <AlertTriangle
                          className="w-4 h-4 text-[#f2b84b] shrink-0 mt-0.5"
                        />
                        <div className="text-sm text-[#bcc5d1]">
                          <span className="font-medium">Scope:</span> {a.scope.join(", ")}
                        </div>
                      </div>
                      <div className="flex items-start gap-2">
                        <div className="w-4 shrink-0" />
                        <div className="text-sm text-[#bcc5d1]">
                          <span className="font-medium">Impact:</span> {a.impact}
                        </div>
                      </div>
                      {a.validation_evidence.length > 0 && (
                        <div>
                          <div className="flex items-start gap-2 mb-1">
                            <div className="w-4 shrink-0" />
                            <div className="text-sm text-[#bcc5d1]">
                              <span className="font-medium">Evidence:</span>{" "}
                              {a.validation_evidence.join("; ")}
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                    <Separator />
                    <div className="flex items-center gap-2">
                      <div className="flex-1">
                        <label
                          className="text-xs font-medium text-muted-foreground block mb-1"
                        >
                          Decision reason
                        </label>
                        <Textarea
                          id={`reason-${a.request_id}`}
                          rows={2}
                          className="w-full"
                          placeholder="Optional reason…"
                          onChange={(e) => {
                            setReasons((prev) => ({ ...prev, [a.request_id]: e.target.value }));
                          }}
                        />
                      </div>
                      <div className="flex gap-2">
                        <Button
                          variant="outline"
                          onClick={() => decide(a.request_id, "rejected")}
                          disabled={deciding[a.request_id]}
                          className="flex-1"
                        >
                          {deciding[a.request_id] ? "Deciding…" : (
                            <span className="flex items-center gap-1">
                              <X className="w-4 h-4" /> Reject
                            </span>
                          )}
                        </Button>
                        <Button
                          onClick={() => decide(a.request_id, "approved")}
                          disabled={deciding[a.request_id]}
                          className="flex-1 bg-emerald-500 text-[#07110a] hover:bg-emerald-400"
                        >
                          {deciding[a.request_id] ? "Deciding…" : (
                            <span className="flex items-center gap-1">
                              <ShieldCheck className="w-4 h-4" /> Approve
                            </span>
                          )}
                        </Button>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {recent.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Recent decisions</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="rounded-md border border-[#202733] bg-[#0d1016] overflow-hidden">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-[#202733]">
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Request
                    </th>
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Operation
                    </th>
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Mission
                    </th>
                    <th
                      className="text-center px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Decision
                    </th>
                    <th
                      className="text-right px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      When
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {recent.map((a) => (
                    <tr
                      key={a.request_id}
                      className="border-b border-[#202733]/50"
                    >
                      <td className="px-4 py-3 font-mono text-xs text-[#8d98a8]">{a.request_id}</td>
                      <td className="px-4 py-3 text-xs text-[#bcc5d1]">{a.operation}</td>
                      <td className="px-4 py-3 font-mono text-xs">{a.mission_id}</td>
                      <td className="px-4 py-3 text-center">
                        <Badge
                          variant={a.status === "approved" ? "default" : "destructive"}
                          className="text-xs"
                        >
                          {a.status}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-muted-foreground">
                        {new Date(a.decided_utc ?? a.created_utc).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}