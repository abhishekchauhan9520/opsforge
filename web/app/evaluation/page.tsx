"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { getEvaluation } from "@/lib/api";

export default function EvaluationPage() {
  const [scorecard, setScorecard] = useState<Record<string, Record<string, number>>>({});
  const [error, setError] = useState("");

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => {
      void getEvaluation().then((result) => setScorecard(result.scorecard)).catch((caught: unknown) => setError(caught instanceof Error ? caught.message : "Evaluation unavailable"));
    });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  return (
    <main className="route-shell"><header className="route-header"><div><span className="eyebrow">INTELLIGENCE / GOLDEN SET</span><h1>Evaluation Scorecard</h1></div><Link href="/" className="secondary">← Overview</Link></header>{error && <div className="gate-lock"><span>EVALUATION STATUS</span><b>{error}</b></div>}<div className="panel table-panel"><table><thead><tr><th>Rule Family</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th><th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th></tr></thead><tbody>{Object.entries(scorecard).map(([family, metric]) => <tr key={family}><td>{family}</td><td>{metric.tp}</td><td>{metric.fp}</td><td>{metric.fn}</td><td>{metric.tn}</td><td>{metric.precision.toFixed(2)}</td><td>{metric.recall.toFixed(2)}</td><td>{metric.f1.toFixed(2)}</td><td>{metric.fpr.toFixed(2)}</td></tr>)}</tbody></table></div></main>
  );
}
