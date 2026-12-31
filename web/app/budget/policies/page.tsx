"use client";

import Link from "next/link";
import { type FormEvent, useEffect, useState } from "react";
import {
  type BudgetPolicy,
  type BudgetPolicyInput,
  type BudgetPolicyList,
  createBudgetPolicy,
  deactivateBudgetPolicy,
  getBudgetPolicies,
  updateBudgetPolicy,
} from "@/lib/api";

const money = (value: number) => `₹${value.toFixed(2)}`;

export default function BudgetPoliciesPage() {
  const [data, setData] = useState<BudgetPolicyList | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState("Default organization guardrails");
  const [dailyCap, setDailyCap] = useState("50");
  const [missionCap, setMissionCap] = useState("5");
  const [workerSteps, setWorkerSteps] = useState("10");
  const [active, setActive] = useState(true);

  async function reload() {
    setLoading(true);
    try {
      setData(await getBudgetPolicies());
      setError("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Budget policies unavailable");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => {
      void reload();
    });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  function resetForm() {
    setEditingId(null);
    setName("Default organization guardrails");
    setDailyCap("50");
    setMissionCap("5");
    setWorkerSteps("10");
    setActive(true);
  }

  function editPolicy(policy: BudgetPolicy) {
    setEditingId(policy.id);
    setName(policy.name);
    setDailyCap(String(policy.daily_cap_inr));
    setMissionCap(String(policy.per_mission_cap_inr));
    setWorkerSteps(String(policy.worker_step_cap));
    setActive(policy.is_active);
    setError("");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const daily = Number(dailyCap);
    const mission = Number(missionCap);
    const steps = Number(workerSteps);
    if (
      !name.trim() ||
      !Number.isFinite(daily) ||
      !Number.isFinite(mission) ||
      !Number.isInteger(steps) ||
      daily < 0 ||
      mission < 0 ||
      steps < 0
    ) {
      setError("Enter a policy name and non-negative valid limits.");
      return;
    }

    const payload: BudgetPolicyInput = {
      name: name.trim(),
      daily_cap_inr: daily,
      per_mission_cap_inr: mission,
      worker_step_cap: steps,
      is_active: active,
    };
    setSaving(true);
    try {
      if (editingId) {
        await updateBudgetPolicy(editingId, payload);
      } else {
        await createBudgetPolicy(payload);
      }
      resetForm();
      await reload();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Policy could not be saved");
    } finally {
      setSaving(false);
    }
  }

  async function disablePolicy(policy: BudgetPolicy) {
    setSaving(true);
    try {
      await deactivateBudgetPolicy(policy.id);
      if (editingId === policy.id) resetForm();
      await reload();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Policy could not be deactivated");
    } finally {
      setSaving(false);
    }
  }

  return (
    <main className="route-shell">
      <header className="route-header">
        <div>
          <span className="eyebrow">SETTINGS / FINANCIAL CONTROLS</span>
          <h1>Organization budget policies</h1>
          <p className="muted">
            Active policies reserve spend before hosted requests and constrain mission execution.
          </p>
        </div>
        <Link href="/budget" className="secondary">← Budget overview</Link>
      </header>

      {error && <div className="gate-lock"><span>POLICY STATUS</span><b>{error}</b></div>}

      {data?.migration_required && (
        <div className="gate-lock">
          <span>DATABASE MIGRATION REQUIRED</span>
          <b>Apply the OpsForge Alembic migrations before creating budget policies.</b>
        </div>
      )}

      {data?.effective && (
        <section className="panel">
          <span className="eyebrow">EFFECTIVE LIMITS · STRICTEST ACTIVE POLICY</span>
          <div className="stat-grid">
            <div><small>Organization daily cap</small><strong>{money(data.effective.daily_cap_inr)}</strong></div>
            <div><small>Per-mission cap</small><strong>{money(data.effective.per_mission_cap_inr)}</strong></div>
            <div><small>Worker-step cap</small><strong>{data.effective.worker_step_cap}</strong></div>
            <div><small>Active policies</small><strong>{data.effective.policy_count}</strong></div>
          </div>
        </section>
      )}

      <section className="panel">
        <span className="eyebrow">{editingId ? "EDIT POLICY" : "CREATE POLICY"}</span>
        <form className="policy-form" onSubmit={savePolicy}>
          <label>
            Policy name
            <input value={name} onChange={(event) => setName(event.target.value)} maxLength={200} required />
          </label>
          <div className="policy-form-grid">
            <label>
              Daily organization cap (INR)
              <input type="number" min="0" step="0.01" value={dailyCap} onChange={(event) => setDailyCap(event.target.value)} required />
            </label>
            <label>
              Per-mission cap (INR)
              <input type="number" min="0" step="0.01" value={missionCap} onChange={(event) => setMissionCap(event.target.value)} required />
            </label>
            <label>
              Worker-step cap
              <input type="number" min="0" step="1" value={workerSteps} onChange={(event) => setWorkerSteps(event.target.value)} required />
            </label>
          </div>
          <label className="checkbox-line">
            <input type="checkbox" checked={active} onChange={(event) => setActive(event.target.checked)} />
            Active policy
          </label>
          <div className="button-row">
            <button className="primary" type="submit" disabled={saving || data?.migration_required}>
              {saving ? "Saving…" : editingId ? "Save changes" : "Create policy"}
            </button>
            {editingId && (
              <button className="secondary" type="button" disabled={saving} onClick={resetForm}>
                Cancel edit
              </button>
            )}
          </div>
        </form>
      </section>

      <section className="panel">
        <div className="route-header">
          <div>
            <span className="eyebrow">POLICY REGISTER</span>
            <h2>Saved policies</h2>
          </div>
          <span className="muted">{data?.policies.length ?? 0} policies</span>
        </div>
        {loading ? (
          <p className="muted">Loading policies…</p>
        ) : !data?.policies.length ? (
          <p className="muted">No policies saved. The global installation cap and mission-specific cap remain in effect.</p>
        ) : (
          <div className="policy-list">
            {data.policies.map((policy) => (
              <article className="policy-card" key={policy.id}>
                <div>
                  <div className="policy-title">
                    <h3>{policy.name}</h3>
                    <span className={policy.is_active ? "status-pill active" : "status-pill"}>{policy.is_active ? "Active" : "Inactive"}</span>
                  </div>
                  <p className="muted">
                    Daily {money(policy.daily_cap_inr)} · Mission {money(policy.per_mission_cap_inr)} · {policy.worker_step_cap} worker steps
                  </p>
                </div>
                <div className="button-row">
                  <button type="button" className="secondary" onClick={() => editPolicy(policy)} disabled={saving}>
                    Edit
                  </button>
                  {policy.is_active && (
                    <button type="button" className="secondary" onClick={() => void disablePolicy(policy)} disabled={saving}>
                      Deactivate
                    </button>
                  )}
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="panel">
        <span className="eyebrow">ENFORCEMENT NOTES</span>
        <ul>
          <li>All active named policies apply as organization guardrails; the lowest value for each cap wins.</li>
          <li>A zero daily or per-mission cap blocks hosted spending; a zero worker-step cap stops mission execution before provider calls.</li>
          <li>The global installation budget remains an additional platform-wide safety ceiling.</li>
          <li>Deactivation preserves the policy record for audit and history.</li>
        </ul>
      </section>
    </main>
  );
}
