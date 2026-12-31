"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { authFetch, cancelMission, type MissionJob } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { X, Play, Pause, StopCircle, TrendingUp, RefreshCw } from "lucide-react";

type Event = {
  event_id: string;
  mission_id: string;
  event_type: string;
  sequence: number;
  payload: Record<string, unknown>;
  actor?: string | null;
  correlation_id?: string | null;
  timestamp: string;
};

type Snapshot = {
  mission_id: string;
  lifecycle_state: string;
  status: string;
  done: boolean;
  cancelled: boolean;
  halt_reason: string;
  worker_steps: number;
  spend_inr: number;
  trace_events: number;
  findings: number;
  diff_files: number;
  [key: string]: unknown;
};

const SEVERITY_COLOR: Record<string, string> = {
  CRITICAL: "#ff9c9c",
  HIGH: "#f2b84b",
  MEDIUM: "#65d8d0",
  LOW: "#51c878",
  INFO: "#8d98a8",
};

export default async function MissionPage({ params }: { params: Promise<{ id: string }> }) {
  const missionId = (await params).id;
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [events, setEvents] = useState<Event[]>([]);
  const [lastSeq, setLastSeq] = useState(0);
  const [loading, setLoading] = useState(true);
  const [streaming, setStreaming] = useState(false);
  const [error, setError] = useState("");
  const esRef = useRef<EventSource | null>(null);

  const loadSnapshot = async () => {
    try {
      const resp = await authFetch(`/api/missions/${missionId}/snapshot`);
      if (resp.ok) {
        const data = await resp.json();
        setSnapshot(data);
        setLastSeq((data.trace_events ?? 0) || 0);
      }
    } catch {
      setError("Failed to load mission snapshot");
    }
  };

  const startStream = () => {
    if (esRef.current) esRef.current.close();
    const url = new URL(`/api/missions/${missionId}/events`, window.location.origin);
    url.searchParams.set("after_sequence", String(lastSeq));
    const es = new EventSource(url.toString());
    esRef.current = es;
    setStreaming(true);
    es.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data) as Event;
        setEvents((prev) => [...prev, data]);
        setLastSeq(data.sequence);
      } catch {
        /* ignore malformed */
      }
    };
    es.onerror = () => {
      es.close();
      esRef.current = null;
      setStreaming(false);
      // Reconnect after 2s
      setTimeout(startStream, 2000);
    };
  };

  useEffect(() => {
    void loadSnapshot();
    startStream();
    return () => {
      if (esRef.current) esRef.current.close();
    };
  }, [missionId]);

  useEffect(() => {
    // Poll snapshot every 5s when not streaming reliably
    const id = setInterval(async () => {
      if (!streaming) {
        await loadSnapshot();
      }
    }, 5000);
    return () => clearInterval(id);
  }, [streaming, missionId]);

  const handleCancel = async () => {
    if (!window.confirm("Cancel this mission? Completed steps will be preserved for resume.")) return;
    try {
      await cancelMission(missionId, "cancelled from mission page");
      await loadSnapshot();
    } catch {
      setError("Failed to cancel mission");
    }
  };

  if (!snapshot) {
    return (
      <div className="flex h-screen items-center justify-center">
        <div className="flex flex-col items-center gap-3">
          <div className="h-8 w-32 rounded bg-[#11151c] animate-pulse" />
          <div className="h-4 w-16 rounded bg-[#202733] animate-pulse" />
        </div>
      </div>
    );
  }

  const elapsed = snapshot.updated_utc ? new Date(snapshot.updated_utc as string).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "--:--";

  return (
    <div className="space-y-6">
      {/* Top status strip */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between p-4">
          <div className="flex items-center gap-3">
            <Badge variant={snapshot.status === "running" ? "default" : snapshot.status === "queued" ? "secondary" : "outline"}>
              {snapshot.status}
            </Badge>
            <Badge variant="outline">{snapshot.lifecycle_state}</Badge>
          </div>
          <div className="flex items-center gap-6 text-xs font-mono text-[#8d98a8]">
            <div className="flex items-center gap-1">
              <TrendingUp className="w-3 h-3" />
              <span>₹{snapshot.spend_inr?.toFixed(4) ?? "0.0000"}</span>
            </div>
            <div className="flex items-center gap-1">
              <RefreshCw className="w-3 h-3" />
              <span>{snapshot.worker_steps} steps</span>
            </div>
            <div className="flex items-center gap-1">
              <span>{elapsed}</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={handleCancel} disabled={snapshot.done || snapshot.cancelled}>
              <StopCircle className="w-4 h-4" /> Cancel
            </Button>
          </div>
        </CardHeader>
      </Card>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/10 p-4 text-destructive text-sm">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Main event timeline */}
        <div className="lg:col-span-3 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">Event timeline</h2>
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono text-[#8d98a8]">{events.length} events</span>
              <button
                onClick={() => {
                  setLastSeq(0);
                  setEvents([]);
                  startStream();
                }}
                className="p-1.5 text-[#8d98a8] hover:text-[#edf2f7]"
              >
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>
          <div className="rounded-md border border-[#202733] bg-[#0d1016] overflow-hidden max-h-[70vh] overflow-y-auto">
            <div className="border-y border-[#202733]">
              {events.length === 0 && (
                <div className="p-8 text-center text-muted-foreground">No events yet. Stream begins when execution starts.</div>
              )}
              {events.map((ev) => (
                <div key={ev.event_id} className="border-b border-[#202733]/50 p-4 last:border-0">
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-[10px] font-mono text-[#8d98a8]">{ev.event_type}</span>
                    <span className="text-[10px] font-mono text-[#65d8d0]">#{ev.sequence}</span>
                    {ev.actor && <span className="text-[10px] font-mono text-[#8d98a8]">{ev.actor}</span>}
                    <span className="ml-auto text-[10px] font-mono text-[#8d98a8]">{new Date(ev.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</span>
                  </div>
                  <div className="text-xs text-[#bcc5d1] font-mono leading-relaxed">
                    {JSON.stringify(ev.payload, null, 2)}
                  </div>
                </div>
              ))}
              {streaming && (
                <div className="p-4 text-xs text-[#65d8d0] font-mono flex items-center gap-2 animate-pulse">
                  <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" /> Live
                </div>
              )}
              {!streaming && events.length > 0 && (
                <div className="p-4 text-xs text-[#8d98a8] font-mono">Reconnected · last seq #{lastSeq}</div>
              )}
            </div>
          </div>
        </div>

        {/* Right context rail */}
        <div className="lg:col-span-1 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Mission context</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">Mission ID</span>
                  <span className="text-xs font-mono">{snapshot.mission_id}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">Lifecycle</span>
                  <span className="text-xs font-mono">{snapshot.lifecycle_state}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">Status</span>
                  <span className="text-xs font-mono">{snapshot.status}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">Worker steps</span>
                  <span className="text-xs font-mono">{snapshot.worker_steps}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">Trace events</span>
                  <span className="text-xs font-mono">{snapshot.trace_events}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">Findings</span>
                  <span className="text-xs font-mono">{snapshot.findings}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">Diff files</span>
                  <span className="text-xs font-mono">{snapshot.diff_files}</span>
                </div>
              </div>
              <Separator />
              <div className="space-y-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Spend</span>
                <div className="flex items-baseline gap-1">
                  <span className="text-lg font-mono text-[#edf2f7]">₹{snapshot.spend_inr?.toFixed(4) ?? "0.0000"}</span>
                </div>
              </div>
            </CardContent>
          </Card>

          <Tabs defaultValue="findings" className="w-full">
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="findings" className="px-2 py-2 text-xs">Findings</TabsTrigger>
              <TabsTrigger value="artifacts" className="px-2 py-2 text-xs">Artifacts</TabsTrigger>
            </TabsList>
            <TabsContent value="findings" className="space-y-2">
              <Card>
                <CardContent className="p-3">
                  <div className="text-xs text-muted-foreground">Deduplicated findings with evidence</div>
                  <div className="pt-2 text-center text-[#8d98a8] text-xs">Findings will appear here after scanner execution.</div>
                </CardContent>
              </Card>
            </TabsContent>
            <TabsContent value="artifacts" className="space-y-2">
              <Card>
                <CardContent className="p-3">
                  <div className="text-xs text-muted-foreground">Repository-style file browser</div>
                  <div className="pt-2 text-center text-[#8d98a8] text-xs">Artifacts will appear here after remediation.</div>
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>
      </div>
    </div>
  );
}
