"use client";

import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Textarea } from "@/components/ui/form";
import { authFetch } from "@/lib/api";
import { AlertTriangle, Clock } from "lucide-react";

type Finding = {
  rule_id: string;
  severity: string;
  file: string;
  message: string;
  confidence: string;
  evidence: any;
  deterministic: boolean;
};

export default function FindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const resp = await authFetch("/api/findings");
        if (resp.ok) {
          const data = await resp.json();
          setFindings((data as any).static_findings ?? []);
        }
      } catch {
        /* offline */
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  const filtered = findings.filter((f) => {
    const matchQuery =
      f.rule_id.toLowerCase().includes(query.toLowerCase()) ||
      f.file.toLowerCase().includes(query.toLowerCase()) ||
      f.message.toLowerCase().includes(query.toLowerCase());
    return matchQuery;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Findings</h1>
          <p className="text-sm text-muted-foreground">Security and operational findings</p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Findings list</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="p-8 text-center text-muted-foreground">Loading findings…</div>
          ) : findings.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
              <Clock className="w-8 h-8 text-[#8d98a8] mb-3" />
              <p>No findings</p>
            </div>
          ) : (
            <div className="space-y-4">
              {findings.map((f) => (
                <Card key={f.rule_id} className="border-[#202733] bg-[#0d1016]">
                  <CardContent className="p-4">
                    <div className="flex items-start justify-between gap-4 mb-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-mono">{f.rule_id}</span>
                          <Badge
                            variant={f.severity === "high" || f.severity === "critical" ? "destructive" : "secondary"}
                          >
                            {f.severity}
                          </Badge>
                        </div>
                        <div className="text-sm font-medium mt-1">{f.file}</div>
                        <div className="text-xs text-muted-foreground mt-1">{f.message}</div>
                      </div>
                      <div className="text-right">
                        <div className="text-xs text-[#8d98a8] font-mono">{f.confidence}</div>
                        <div className="text-xs font-mono">{f.deterministic ? "deterministic" : "probabilistic"}</div>
                      </div>
                    </div>
                    <Separator />
                    <div className="flex items-start gap-2 mb-1">
                      <div className="w-4 shrink-0" />
                      <div className="text-sm text-[#bcc5d1]">
                        <span className="font-medium">Evidence:</span> {" "}
                        {typeof f.evidence === "string" ? f.evidence : JSON.stringify(f.evidence)}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}