"""OpsForge CLI: live API probe and multi-agent mission runner."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from core.client import SarvamGateway
from core.orchestrator import run_mission
from core.state import OpsState, TraceEvent
from samples import FULL_ARCHITECT_SPEC, build_state_from_preset


def _print_event(ev: TraceEvent) -> None:
    print(
        f"[step {ev.step:02d}] {ev.agent:<10s} | {ev.action:<22s} | "
        f"{ev.status:<5s} | {ev.latency_ms:7.1f}ms | ₹{ev.estimated_inr:.5f} | {ev.note}"
    )


def run_probe(gateway: SarvamGateway) -> int:
    """Probe live Sarvam /v2 endpoints for Phase 1 assumptions."""
    print("=== OpsForge Sarvam /v2 Live Probe ===")
    results: dict[str, Any] = {}

    # 1. Prism decisions.create (verify output_tokens == 0)
    print("\n[1/4] Probing sarvam-prism client.decisions.create ...")
    try:
        resp = gateway.decide(
            state_payload="Dockerfile uses FROM node:latest and privileged: true in k8s.",
            questions={
                "is_risky": {
                    "type": "noul",
                    "instructions": "Is this configuration risky for production?",
                }
            },
            model="sarvam-prism",
            agent="probe",
        )
        out_tok = int(getattr(resp.usage, "output_tokens", -1))
        in_tok = int(getattr(resp.usage, "input_tokens", -1))
        noul = float(getattr(resp.answers["is_risky"], "noul", -1.0))
        ok = out_tok == 0
        print(f"  PASS={ok} | input_tokens={in_tok}, output_tokens={out_tok}, is_risky={noul:.4f}")
        results["prism"] = {"ok": ok, "input_tokens": in_tok, "output_tokens": out_tok, "noul": noul}
    except Exception as exc:
        print(f"  FAIL: {exc}")
        results["prism"] = {"ok": False, "error": str(exc)}

    # 2. glm5.3-flash reasoning_content + parallel_tool_calls=False
    print("\n[2/4] Probing glm5.3-flash reasoning_content + parallel_tool_calls=False ...")
    try:
        resp = gateway.chat_v2(
            model="glm5.3-flash",
            messages=[{"role": "user", "content": "Reply with OK in JSON: {\"status\": \"OK\"}"}],
            agent="probe",
            max_tokens=256,
            reasoning_effort="low",
            tools=[
                {
                    "type": "function",
                    "function": {
                        "name": "noop",
                        "description": "No-op tool.",
                        "parameters": {"type": "object", "properties": {}},
                    },
                }
            ],
            parallel_tool_calls=False,
        )
        msg = resp.choices[0].message
        has_rc = hasattr(msg, "reasoning_content") and getattr(msg, "reasoning_content", None) is not None
        content = getattr(msg, "content", "")
        print(f"  PASS | has_reasoning_content={has_rc} | content={content!r:.120s}")
        results["glm5.3-flash"] = {"ok": True, "has_reasoning_content": has_rc, "content_preview": str(content)[:120]}
    except Exception as exc:
        print(f"  FAIL: {exc}")
        results["glm5.3-flash"] = {"ok": False, "error": str(exc)}

    # 3. deepseekv4.1-flash-1214 response_format + reasoning_effort
    print("\n[3/4] Probing deepseekv4.1-flash-1214 response_format + reasoning_effort='low' ...")
    try:
        resp = gateway.chat_v2(
            model="deepseekv4.1-flash-1214",
            messages=[{"role": "user", "content": "Return JSON: {\"status\": \"ok\", \"exit_code\": 137}"}],
            agent="probe",
            max_tokens=256,
            reasoning_effort="low",
            response_format={"type": "json_object"},
        )
        content = getattr(resp.choices[0].message, "content", "")
        print(f"  PASS | response_format accepted | content={content!r:.120s}")
        results["deepseek_1214"] = {"ok": True, "content_preview": str(content)[:120]}
    except Exception as exc:
        print(f"  NOTE/FAIL: {exc}")
        results["deepseek_1214"] = {"ok": False, "error": str(exc)}

    # 4. sarvam-105b reasoning_effort=None vs "low" fallback
    print("\n[4/4] Probing sarvam-105b reasoning_effort=None vs 'low' ...")
    try:
        resp = gateway.chat_v2(
            model="sarvam-105b",
            messages=[{"role": "user", "content": "Say 'OpsForge ready' in one short line."}],
            agent="probe",
            max_tokens=256,
            reasoning_effort=None,
        )
        content = getattr(resp.choices[0].message, "content", "")
        print(f"  PASS (effort=None accepted) | content={content!r:.120s}")
        results["sarvam_105b"] = {"ok": True, "effort_none_accepted": True, "content_preview": str(content)[:120]}
    except Exception as exc:
        print(f"  effort=None rejected ({exc}); retrying with reasoning_effort='low' ...")
        try:
            resp = gateway.chat_v2(
                model="sarvam-105b",
                messages=[{"role": "user", "content": "Say 'OpsForge ready' in one short line."}],
                agent="probe",
                max_tokens=256,
                reasoning_effort="low",
            )
            content = getattr(resp.choices[0].message, "content", "")
            print(f"  PASS (fallback effort='low') | content={content!r:.120s}")
            results["sarvam_105b"] = {
                "ok": True,
                "effort_none_accepted": False,
                "fallback_effort": "low",
                "content_preview": str(content)[:120],
            }
        except Exception as exc2:
            print(f"  FAIL: {exc2}")
            results["sarvam_105b"] = {"ok": False, "error": str(exc2)}

    total_inr = sum(e.estimated_inr for e in gateway.get_ledger())
    print(f"\nProbe complete. Total spend: ₹{total_inr:.5f}")
    return 0 if all(v.get("ok") for v in results.values()) else 1


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="OpsForge Phase 1 CLI")
    parser.add_argument("--probe", action="store_true", help="Run live Sarvam /v2 API probe")
    parser.add_argument("--preset", choices=["a", "b", "c"], help="Run preset mission (a, b, or c)")
    parser.add_argument("--goal", type=str, help="Custom mission goal")
    parser.add_argument("--lang", choices=["English", "Hinglish"], default=None, help="Output language")
    parser.add_argument("--full-architect", action="store_true", help="Start with empty artifacts using full architect spec")
    parser.add_argument("--json-out", type=str, help="Optional path to save final OpsState JSON")
    args = parser.parse_args()

    gateway = SarvamGateway()

    if args.probe:
        return run_probe(gateway)

    if args.preset:
        state = build_state_from_preset(args.preset, language=args.lang, goal=args.goal)
    elif args.full_architect:
        state = OpsState(
            user_goal=args.goal or FULL_ARCHITECT_SPEC,
            language=args.lang or "English",
            cloud_target="AWS",
        )
    elif args.goal:
        state = OpsState(
            user_goal=args.goal,
            language=args.lang or "English",
            cloud_target="AWS",
        )
    else:
        parser.print_help()
        return 1

    print(f"Starting OpsForge mission {state.mission_id} (lang={state.language})")
    run_mission(state, gateway, on_event=_print_event)
    print(
        f"\nDone: worker_steps={state.worker_steps}, diffs={len(state.diffs)}, "
        f"redactions={state.total_redactions()}, total_inr=₹{state.total_inr():.5f}"
    )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(state.to_json(), encoding="utf-8")
        print(f"Saved JSON output to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
