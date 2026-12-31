"use client";

import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardHeader, CardContent } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { FileText, Clock } from "lucide-react";
import { authFetch } from "@/lib/api";

type AuditEvent = {
  event_id: string;
  mission_id: string;
  request_id?: string;
  action: string;
  principal: string;
  outcome: string;
  timestamp_utc: string;
  ip: string;
  user_agent: string;
};

export default function AuditPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    try {
      const resp = await authFetch("/api/audit");
      if (resp.ok) {
        const data = await resp.json();
        setEvents(data.events ?? []);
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

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">
            Security audit log
          </h1>
          <p className="text-sm text-muted-foreground">
            Append-only SHA-256 hash-chain JSONL + relational audit_events table
          </p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <span className="text-lg font-semibold">Audit events</span>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="p-8 text-center text-muted-foreground">Loading audit log…</div>
          ) : events.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
              <Clock className="w-8 h-8 text-[#8d98a8] mb-3" />
              <p>No audit events</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-[#202733]">
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Event ID
                    </th>
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Mission
                    </th>
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Action
                    </th>
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Outcome
                    </th>
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Principal
                    </th>
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      Timestamp
                    </th>
                    <th
                      className="text-left px-4 py-3 text-xs font-medium text-muted-foreground"
                    >
                      IP
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((e) => (
                    <tr
                      key={e.event_id}
                      className="border-b border-[#202733]/50"
                    >
                      <td className="px-4 py-3 font-mono text-xs text-[#8d98a8]">
                        {e.event_id}
                      </td>
                      <td className="px-4 py-3 text-xs text-[#bcc5d1]">
                        {e.mission_id}
                      </td>
                      <td className="px-4 py-3 text-xs text-[#bcc5d1]">
                        {e.action}
                      </td>
                      <td className="px-4 py-3 text-xs">
                        <Badge
                          variant={e.outcome === "success" ? "default" : "destructive"}
                        >
                          {e.outcome}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 text-xs text-[#cbd5e1]">
                        {e.principal}
                      </td>
                      <td className="px-4 py-3 text-xs text-muted-foreground">
                        {new Date(e.timestamp_utc).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-xs text-muted-foreground">
                        {e.ip}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}