"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { getBudget } from "@/lib/api";

export default function BudgetPage() {
  const [budget, setBudget] = useState<Record<string, number>>({});
  const [error, setError] = useState("");

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => {
      void getBudget().then(setBudget).catch((caught: unknown) => setError(caught instanceof Error ? caught.message : "Budget unavailable"));
    });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  return (
    <main className="route-shell">
      <header className="route-header"><div><span className="eyebrow">FINANCE / BUDGET & USAGE</span><h1>Budget & Usage</h1></div><Link href="/" className="secondary">← Overview</Link></header>
      {error && <div className="gate-lock"><span>BUDGET STATUS</span><b>{error}</b></div>}
      <div className="gate-layout"><section className="panel"><span className="eyebrow">DAILY SPEND</span><h2>₹{Number(budget.daily_spend_inr ?? 0).toFixed(4)}</h2><p>of ₹{Number(budget.daily_cap_inr ?? 0).toFixed(2)}</p></section><section className="panel"><span className="eyebrow">DAILY REMAINING</span><h2>₹{Number(budget.daily_remaining_inr ?? 0).toFixed(4)}</h2><p>hard budget wall</p></section><section className="panel"><span className="eyebrow">HISTORICAL MISSIONS</span><h2>₹{Number(budget.historical_mission_spend_inr ?? 0).toFixed(4)}</h2><p>{Number(budget.historical_mission_count ?? 0)} saved missions</p></section></div>
    </main>
  );
}
