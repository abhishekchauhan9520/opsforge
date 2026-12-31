"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { type BudgetSummary, getBudget } from "@/lib/api";

function inr(value: number | null | undefined, digits = 4): string {
  return value === null || value === undefined ? "—" : `₹${value.toFixed(digits)}`;
}

export default function BudgetPage() {
  const [budget, setBudget] = useState<BudgetSummary | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => {
      void getBudget()
        .then(setBudget)
        .catch((caught: unknown) =>
          setError(caught instanceof Error ? caught.message : "Budget unavailable"),
        );
    });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  return (
    <main className="route-shell">
      <header className="route-header">
        <div>
          <span className="eyebrow">FINANCE / BUDGET & USAGE</span>
          <h1>Budget & Usage</h1>
          <p className="muted">Spend and reservations for your organization.</p>
        </div>
        <div className="button-row">
          <Link href="/budget/policies" className="secondary">Manage policies</Link>
          <Link href="/" className="secondary">← Overview</Link>
        </div>
      </header>

      {error && <div className="gate-lock"><span>BUDGET STATUS</span><b>{error}</b></div>}

      <div className="gate-layout">
        <section className="panel">
          <span className="eyebrow">DAILY SPEND</span>
          <h2>{inr(budget?.daily_spend_inr)}</h2>
          <p>
            {budget?.daily_cap_inr == null
              ? "No organization daily cap configured"
              : `of ${inr(budget.daily_cap_inr, 2)} organization limit`}
          </p>
        </section>
        <section className="panel">
          <span className="eyebrow">DAILY REMAINING</span>
          <h2>{inr(budget?.daily_remaining_inr)}</h2>
          <p>
            {budget?.daily_remaining_inr == null
              ? "Set an active organization policy to show remaining headroom"
              : `${inr(budget?.daily_reserved_inr)} currently reserved`}
          </p>
        </section>
        <section className="panel">
          <span className="eyebrow">HISTORICAL MISSIONS</span>
          <h2>{inr(budget?.historical_mission_spend_inr)}</h2>
          <p>{budget?.historical_mission_count ?? 0} saved missions</p>
        </section>
      </div>

      <section className="panel">
        <span className="eyebrow">EFFECTIVE ORGANIZATION GUARDRAILS</span>
        <div className="stat-grid">
          <div><small>Per-mission cap</small><strong>{inr(budget?.per_mission_cap_inr, 2)}</strong></div>
          <div><small>Worker-step cap</small><strong>{budget?.worker_step_cap ?? "—"}</strong></div>
          <div><small>Active policies</small><strong>{budget?.active_policy_count ?? 0}</strong></div>
        </div>
      </section>
    </main>
  );
}
