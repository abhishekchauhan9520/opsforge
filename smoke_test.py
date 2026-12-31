"""Live end-to-end smoke test for OpsForge Missions A (English), B (Hinglish), and C (English)."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.budget import shared_budget_tracker
from core.client import SarvamGateway
from core.orchestrator import run_mission
from core.state import OpsState, TraceEvent
from samples import build_state_from_preset


def _is_ordered_subsequence(seq: list[str], target: list[str]) -> bool:
    it = iter(seq)
    return all(item in it for item in target)


def _print_event(ev: TraceEvent) -> None:
    print(
        f"  [step {ev.step:02d}] {ev.agent:<10s} | {ev.action:<20s} | "
        f"{ev.status:<5s} | {ev.latency_ms:7.1f}ms | ₹{ev.estimated_inr:.5f} | {ev.note[:110]}"
    )


def _agent_ledger_summary(state: OpsState) -> dict[str, dict[str, Any]]:
    by_agent: dict[str, dict[str, Any]] = {}
    for e in state.ledger:
        row = by_agent.setdefault(
            e.agent,
            {"calls": 0, "in_tok": 0, "out_tok": 0, "inr": 0.0},
        )
        row["calls"] += 1
        row["in_tok"] += e.input_tokens
        row["out_tok"] += e.output_tokens
        row["inr"] = round(row["inr"] + e.estimated_inr, 6)
    return by_agent


def _print_mission_report(label: str, state: OpsState) -> None:
    print(f"\n--- {label} Report ({state.mission_id}) ---")
    print(f"Total INR: ₹{state.total_inr():.5f} | Worker steps: {state.worker_steps} | Redactions: {state.total_redactions()}")
    if state.gate_history:
        first = state.gate_history[0]
        last = state.gate_history[-1]
        print(
            f"Gate Before: {first['decision']} (CRIT={first['critical_count']}, HIGH={first['high_count']}, "
            f"raw_probs={first['prism_raw']['release_probabilities']})"
        )
        print(
            f"Gate After : {last['decision']} (CRIT={last['critical_count']}, HIGH={last['high_count']}, "
            f"raw_probs={last['prism_raw']['release_probabilities']})"
        )
    if state.diffs:
        print(f"Diff preview ({state.diffs[0]['file']}):")
        for line in state.diffs[0]["diff"].splitlines()[:15]:
            print(f"  {line}")
    if state.rca:
        print(f"RCA: {state.rca.get('root_cause', '')[:200]} | resource={state.rca.get('affected_resource')}")
    print(f"Meta-Judge: {state.judge_report}")
    print(f"Per-agent ledger: {_agent_ledger_summary(state)}")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    gateway = SarvamGateway(budget_tracker=shared_budget_tracker())
    all_results: dict[str, Any] = {}
    failures: list[str] = []

    missions = [
        ("A", "a", "English", ["auditor", "remediator", "auditor", "comms", "judge"], 3.00),
        ("B", "b", "Hinglish", ["debugger", "comms", "judge"], 1.50),
        ("C", "c", "English", ["auditor", "remediator", "auditor", "comms", "judge"], 3.00),
    ]

    for label, preset, lang, expected_subseq, spend_cap in missions:
        print(f"\n================ MISSION {label} ({lang}) ================")
        state = build_state_from_preset(preset, language=lang)
        run_mission(state, gateway, on_event=_print_event)
        _print_mission_report(f"Mission {label}", state)

        worker_seq = [e.agent for e in state.trace if e.agent != "supervisor"]
        print(f"Non-supervisor sequence: {worker_seq}")

        if not _is_ordered_subsequence(worker_seq, expected_subseq):
            failures.append(f"Mission {label}: sequence {worker_seq} missing expected {expected_subseq}")

        if label in {"A", "C"}:
            if not state.gate_history:
                failures.append(f"Mission {label}: empty gate_history")
            else:
                if state.gate_history[0]["decision"] not in {"BLOCK", "HUMAN_REVIEW"}:
                    failures.append(f"Mission {label}: gate_history[0] was {state.gate_history[0]['decision']}")
                if len(state.gate_history) >= 2:
                    if state.gate_history[-1]["critical_count"] > state.gate_history[0]["critical_count"]:
                        failures.append(f"Mission {label}: CRITICAL count did not reduce/hold")
                    if state.gate_history[0]["critical_count"] > 0 and state.gate_history[-1]["critical_count"] >= state.gate_history[0]["critical_count"]:
                        failures.append(f"Mission {label}: CRITICAL count did not reduce")
            if len(state.diffs) < 1:
                failures.append(f"Mission {label}: expected >= 1 unified diff")

        if label == "B":
            if state.total_redactions() < 1:
                failures.append("Mission B: expected redactions_applied >= 1")
            if not state.rca or not state.rca.get("root_cause"):
                failures.append("Mission B: missing populated rca")

        if not state.runbook:
            failures.append(f"Mission {label}: missing runbook")
        if not state.judge_report:
            failures.append(f"Mission {label}: missing judge_report")
        if state.total_inr() >= spend_cap:
            failures.append(f"Mission {label}: spend ₹{state.total_inr():.4f} >= cap ₹{spend_cap:.2f}")

        for entry in state.ledger:
            if entry.model == "sarvam-prism" and entry.output_tokens != 0:
                failures.append(f"Mission {label}: Prism output_tokens={entry.output_tokens} != 0")

        all_results[f"mission_{label}"] = {
            "state": state.to_dict(),
            "agent_ledger": _agent_ledger_summary(state),
            "non_supervisor_sequence": worker_seq,
        }

    out_path = Path("runs") / f"smoke_{ts}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(
            {
                "timestamp": ts,
                "failures": failures,
                "missions": all_results,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print(f"\nSaved smoke test artifact to {out_path}")

    if failures:
        print("\nSMOKE TEST ASSERTION FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("\nALL SMOKE TEST ASSERTIONS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
