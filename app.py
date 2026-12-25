"""OpsForge Mission Control — Live Streamlit UI powered by pure-Python multi-agent engine."""

from __future__ import annotations

import io
import json
import os
import zipfile
from pathlib import Path
from typing import Any

import streamlit as st
from dotenv import load_dotenv

from core.bundle import build_pr_bundle_zip
from core.client import SarvamGateway
from core.gate import INDIC_CONFIDENCE_NOTE
from core.github_loader import fetch_public_github_repo
from core.orchestrator import iter_mission
from core.state import OpsState, TraceEvent
from core.tools import scan_all_artifacts
from core.voice import (
    VERIFIED_BULBUL_V4_SPEAKERS,
    dictate_postmortem_note,
    synthesize_p0_briefing,
    transcribe_voice_command,
)
from samples import FULL_ARCHITECT_SPEC, build_state_from_preset

st.set_page_config(page_title="OpsForge", page_icon="🛠️", layout="wide")

CUSTOM_CSS = """
<style>
  .stApp {
    background-color: #0b0f17;
    color: #e6edf3;
  }
  .ops-pill-ok {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 999px;
    background: #103b2a;
    color: #4ade80;
    font-size: 0.78rem;
    font-weight: 600;
    border: 1px solid #1f6b4a;
  }
  .ops-pill-err {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 999px;
    background: #3b1219;
    color: #f87171;
    font-size: 0.78rem;
    font-weight: 600;
    border: 1px solid #7f1d1d;
  }
  .ops-kpi-card {
    background: #111827;
    border: 1px solid #1f2937;
    border-radius: 10px;
    padding: 12px 14px;
    margin-bottom: 8px;
  }
  .ops-kpi-label {
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #9ca3af;
  }
  .ops-kpi-val {
    font-size: 1.25rem;
    font-weight: 700;
    color: #f9fafb;
    margin-top: 2px;
  }
  .ops-badge-block { color: #f87171; font-weight: 700; }
  .ops-badge-review { color: #fbbf24; font-weight: 700; }
  .ops-badge-approve { color: #4ade80; font-weight: 700; }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

PRESET_LABELS = [
    "Preset A — Insecure Dockerfile + K8s",
    "Preset B — K8s OOMKilled / CrashLoopBackOff Log",
    "Preset C — Terraform SG + GitHub Actions",
    "Full Architect (Plain-English Spec)",
    "Public GitHub Repo URL",
    "Custom Input",
]


def _resolve_api_key() -> str:
    """Resolve SARVAM_API_KEY from .env/env first, then Streamlit Cloud secrets."""
    load_dotenv(override=False)
    key = os.getenv("SARVAM_API_KEY", "").strip()
    if key:
        return key
    try:
        secret_val = st.secrets.get("SARVAM_API_KEY", "")
        if isinstance(secret_val, str) and secret_val.strip():
            return secret_val.strip()
    except Exception:
        pass
    return ""


def _build_zip_bytes(artifacts: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(artifacts.keys()):
            zf.writestr(path, artifacts[path].encode("utf-8"))
    return buf.getvalue()


def _save_mission_json(state: OpsState) -> None:
    runs_dir = Path("runs")
    runs_dir.mkdir(parents=True, exist_ok=True)
    out_path = runs_dir / f"{state.mission_id}.json"
    out_path.write_text(state.to_json(), encoding="utf-8")


def _gate_verdict(state: OpsState) -> str:
    if not state.gate_history:
        return "—"
    return str(state.gate_history[-1].get("decision", "—"))


def _judge_score_label(state: OpsState) -> str:
    if not state.judge_report:
        return "—"
    q = float(state.judge_report.get("overall_quality", 0.0))
    return f"{q:.2f} / 4.0"


def _render_kpi_strip(container: Any, state: OpsState | None, status_text: str) -> None:
    with container.container():
        c1, c2, c3, c4, c5, c6 = st.columns(6)
        worker_steps = state.worker_steps if state else 0
        max_steps = state.max_steps if state else 10
        spend = state.total_inr() if state else 0.0
        redactions = state.total_redactions() if state else 0
        verdict = _gate_verdict(state) if state else "—"
        judge_val = _judge_score_label(state) if state else "—"

        items = [
            (c1, "Status", status_text),
            (c2, "Worker Steps", f"{worker_steps} / {max_steps}"),
            (c3, "Total Spend (₹)", f"₹{spend:.4f}"),
            (c4, "Redactions", str(redactions)),
            (c5, "Gate Verdict", verdict),
            (c6, "Meta-Judge Score", judge_val),
        ]
        for col, label, val in items:
            col.markdown(
                f'<div class="ops-kpi-card"><div class="ops-kpi-label">{label}</div>'
                f'<div class="ops-kpi-val">{val}</div></div>',
                unsafe_allow_html=True,
            )


def _render_event_card(ev: TraceEvent) -> None:
    icon = "🛡️" if ev.agent == "auditor" else (
        "🧭" if ev.agent == "supervisor" else (
            "🛠️" if ev.agent == "remediator" else (
                "🏗️" if ev.agent == "architect" else (
                    "🔎" if ev.agent == "debugger" else (
                        "📢" if ev.agent == "comms" else "⚖️"
                    )
                )
            )
        )
    )
    title = (
        f"{icon} Step {ev.step:02d} — **{ev.agent}** → `{ev.action}` "
        f"| `{ev.status}` | {ev.latency_ms:.1f} ms | ₹{ev.estimated_inr:.5f}"
    )
    with st.expander(title, expanded=(ev.agent in {"auditor", "remediator", "debugger", "judge"})):
        st.caption(ev.note or "No additional note.")
        meta_cols = st.columns(3)
        meta_cols[0].write(f"**Tools:** {', '.join(ev.tool_calls) if ev.tool_calls else 'none'}")
        meta_cols[1].write(f"**Redactions:** {ev.redactions_applied}")
        meta_cols[2].write(f"**Cost:** ₹{ev.estimated_inr:.6f}")

        if ev.decision_probs:
            st.markdown("**Raw Sarvam Prism Probabilities**")
            # Extract flat numeric probabilities for bar chart where applicable
            chart_dict: dict[str, float] = {}
            for k, v in ev.decision_probs.items():
                if isinstance(v, (int, float)):
                    chart_dict[k] = float(v)
                elif isinstance(v, dict):
                    st.json({k: v})
            if chart_dict:
                st.bar_chart(chart_dict)


def _build_initial_state(
    preset_label: str,
    language: str,
    cloud_target: str,
    max_inr: float,
    max_rounds: int,
    custom_goal: str,
    custom_input: str,
) -> OpsState:
    if preset_label.startswith("Preset A"):
        state = build_state_from_preset("a", language=language)
    elif preset_label.startswith("Preset B"):
        state = build_state_from_preset("b", language=language)
    elif preset_label.startswith("Preset C"):
        state = build_state_from_preset("c", language=language)
    elif preset_label.startswith("Full Architect"):
        state = OpsState(
            user_goal=FULL_ARCHITECT_SPEC,
            language=language,
            cloud_target=cloud_target,
        )
    else:
        state = OpsState(
            user_goal=custom_goal.strip() or "Audit, debug, or generate production-hardened DevOps artifacts.",
            language=language,
            cloud_target=cloud_target,
            raw_input=custom_input,
        )
    state.cloud_target = cloud_target
    state.max_inr = float(max_inr)
    state.max_remediation_rounds = int(max_rounds)
    return state


def main() -> None:
    if "ops_state" not in st.session_state:
        st.session_state.ops_state = None
    if "ops_status" not in st.session_state:
        st.session_state.ops_status = "Idle"

    api_key = _resolve_api_key()

    # Header
    st.title("OpsForge — Mission Control")
    st.caption("Pure-Python multi-agent AI DevOps control plane powered exclusively by Sarvam AI `/v2` APIs.")

    # Sidebar
    with st.sidebar:
        st.header("Mission Configuration")
        if api_key:
            st.markdown('<span class="ops-pill-ok">● Key loaded</span>', unsafe_allow_html=True)
        else:
            st.markdown('<span class="ops-pill-err">● Missing SARVAM_API_KEY</span>', unsafe_allow_html=True)

        st.divider()
        preset_label = st.selectbox("Preset", PRESET_LABELS, index=0)
        custom_goal = ""
        custom_input = ""
        github_url = ""
        if preset_label == "Public GitHub Repo URL":
            github_url = st.text_input(
                "GitHub Repo URL",
                placeholder="https://github.com/owner/repo",
            )
            custom_goal = st.text_input(
                "Mission Goal",
                value="Audit the loaded public repository for security, CI, and cross-file issues.",
            )
        elif preset_label == "Custom Input":
            custom_goal = st.text_input("Mission Goal", value="Diagnose incident logs and produce an SRE runbook.")
            custom_input = st.text_area("Logs / Configs / Context", height=160, placeholder="Paste logs or configs...")

        voice_cmd_text = ""
        with st.expander("🎙️ Voice Command Plane (saaras:v4 / dictate)", expanded=False):
            st.caption("Zero-trust: voice commands NEVER bypass the Prism+Clef dual gate.")
            voice_mode = st.radio(
                "Voice Mode",
                ["Command (saaras:v4 codemix)", "Post-Mortem Note (dictate-v1)"],
                index=0,
            )
            audio_clip = st.audio_input("Record command or note (≤30s)") if hasattr(st, "audio_input") else None
            if audio_clip is not None and api_key:
                if st.button("Transcribe Voice Input", use_container_width=True):
                    try:
                        gw_v = SarvamGateway(api_key=api_key)
                        raw_audio = audio_clip.getvalue()
                        if voice_mode.startswith("Command"):
                            res = transcribe_voice_command(
                                raw_audio,
                                gw_v._sarvam,
                                mode="codemix",
                                include_word_timestamps=True,
                            )
                            voice_cmd_text = res["transcript"]
                            st.session_state["last_voice_transcript"] = voice_cmd_text
                            st.success(f"saaras:v4: {voice_cmd_text}")
                        else:
                            res = dictate_postmortem_note(
                                raw_audio,
                                gw_v._sarvam,
                                language_code="hi-IN" if st.session_state.get("ops_lang") == "Hinglish" else "en-IN",
                            )
                            st.session_state["last_voice_transcript"] = res["text"]
                            if res.get("degraded"):
                                st.warning(f"Dictate degraded ({res['degraded']}); showing raw transcript.")
                            st.success(res["text"])
                    except Exception as exc:
                        st.error(f"Voice processing failed: {exc}")
            if st.session_state.get("last_voice_transcript"):
                voice_cmd_text = str(st.session_state["last_voice_transcript"])
                st.text_input("Captured Voice Text", value=voice_cmd_text, disabled=True)

        language = st.radio("Output Language", ["English", "Hinglish"], horizontal=True)
        st.session_state["ops_lang"] = language
        cloud_target = st.selectbox("Cloud Target", ["AWS", "GCP", "Azure", "K8s"], index=0)

        st.subheader("Guardrails")
        max_inr = st.slider("Max INR Budget (₹)", min_value=1.0, max_value=15.0, value=5.0, step=0.5)
        max_rounds = st.slider("Max Remediation Rounds", min_value=1, max_value=3, value=3, step=1)

        col_launch, col_reset = st.columns(2)
        launch_clicked = col_launch.button("Launch Mission", type="primary", use_container_width=True, disabled=not api_key)
        reset_clicked = col_reset.button("Reset", use_container_width=True)

    if reset_clicked:
        st.session_state.ops_state = None
        st.session_state.ops_status = "Idle"
        st.rerun()

    kpi_placeholder = st.empty()
    state: OpsState | None = st.session_state.ops_state
    _render_kpi_strip(kpi_placeholder, state, st.session_state.ops_status)

    tab_trace, tab_gate, tab_artifacts, tab_rca, tab_ledger = st.tabs(
        ["Live Trace", "Security Gate", "Artifacts & Diffs", "RCA & Runbook", "Ledger & Judge"]
    )

    if launch_clicked:
        if not api_key:
            st.error("SARVAM_API_KEY is missing. Add it to .env or Streamlit Community Cloud Secrets.")
        else:
            if preset_label == "Public GitHub Repo URL":
                try:
                    loaded_artifacts = fetch_public_github_repo(github_url)
                except Exception as exc:
                    st.error(f"Failed to load public GitHub repo: {exc}")
                    loaded_artifacts = None
                if loaded_artifacts is not None:
                    state = OpsState(
                        user_goal=custom_goal.strip() or "Audit public GitHub repository.",
                        language=language,
                        cloud_target=cloud_target,
                        artifacts=loaded_artifacts,
                        max_inr=float(max_inr),
                        max_remediation_rounds=int(max_rounds),
                    )
            else:
                state = _build_initial_state(
                    preset_label, language, cloud_target, max_inr, max_rounds, custom_goal, custom_input
                )
            if state is None:
                st.stop()
            st.session_state.ops_state = state
            st.session_state.ops_status = "Running"
            _render_kpi_strip(kpi_placeholder, state, "Running")

            gateway = SarvamGateway(api_key=api_key)
            with tab_trace:
                with st.status(f"Executing mission `{state.mission_id}`...", expanded=True) as status_box:
                    try:
                        for ev in iter_mission(state, gateway, write_jsonl=True, runs_dir="runs"):
                            _render_kpi_strip(kpi_placeholder, state, "Running")
                            _render_event_card(ev)
                        _save_mission_json(state)
                        st.session_state.ops_status = "Complete"
                        status_box.update(
                            label=f"Mission `{state.mission_id}` complete — ₹{state.total_inr():.4f}",
                            state="complete",
                            expanded=False,
                        )
                    except Exception as exc:
                        st.session_state.ops_status = "Error"
                        status_box.update(label=f"Mission failed: {type(exc).__name__}", state="error")
                        st.error(f"Mission halted due to error: {exc}")
            _render_kpi_strip(kpi_placeholder, state, st.session_state.ops_status)

    state = st.session_state.ops_state

    # Tab 1: Live Trace (for completed / reloaded state)
    with tab_trace:
        if not launch_clicked:
            if state is None:
                st.info("Configure a mission in the sidebar and click **Launch Mission**.")
            else:
                st.subheader(f"Trace — `{state.mission_id}`")
                for ev in state.trace:
                    _render_event_card(ev)

    # Tab 2: Security Gate
    with tab_gate:
        if state is None or not state.gate_history:
            st.info("No security gate history yet. Run a config audit mission (Preset A, C, or Full Architect).")
        else:
            before = state.gate_history[0]
            after = state.gate_history[-1]
            c_before, c_after = st.columns(2)
            with c_before:
                st.markdown("### Before (Initial Gate)")
                st.metric("Decision", before.get("decision", "—"))
                st.write(
                    f"CRITICAL: **{before.get('critical_count', 0)}** | "
                    f"HIGH: **{before.get('high_count', 0)}** | "
                    f"Total: **{before.get('total_findings', 0)}**"
                )
                st.json(before.get("prism_raw", {}))
            with c_after:
                st.markdown("### After (Latest Gate)")
                st.metric("Decision", after.get("decision", "—"))
                st.write(
                    f"CRITICAL: **{after.get('critical_count', 0)}** | "
                    f"HIGH: **{after.get('high_count', 0)}** | "
                    f"Total: **{after.get('total_findings', 0)}**"
                )
                st.json(after.get("prism_raw", {}))

            st.info(INDIC_CONFIDENCE_NOTE)
            if after.get("clef_raw") is not None:
                st.markdown(
                    f"**Dual-Model Consensus (`sarvam-prism` + `clef`):** "
                    f"Models Agree = `{after.get('models_agree', True)}` | "
                    f"Injection Fired = `{after.get('injection_detected', False)}` | "
                    f"High Blast Radius = `{after.get('blast_radius_high', False)}`"
                )
                with st.expander("Clef Secondary Model Raw Probabilities"):
                    st.json(after.get("clef_raw", {}))

            st.divider()
            findings = state.static_findings or scan_all_artifacts(state.artifacts)
            sev_filter = st.multiselect(
                "Filter Findings by Severity",
                ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            )
            filtered = [f for f in findings if f.get("severity") in sev_filter]
            if filtered:
                st.dataframe(filtered, use_container_width=True, hide_index=True)
            else:
                st.success("Zero deterministic findings matching the selected severity filter.")

    # Tab 3: Artifacts & Diffs
    with tab_artifacts:
        if state is None or not state.artifacts:
            st.info("No artifacts available for this mission yet.")
        else:
            artifact_names = sorted(state.artifacts.keys())
            selected = st.selectbox("Select Artifact", artifact_names)

            matching_diffs = [d for d in state.diffs if d.get("file") == selected]
            if matching_diffs:
                st.markdown(f"### Unified Diff(s) — `{selected}`")
                for d in matching_diffs:
                    st.caption(f"Round {d.get('round', '?')}")
                    st.code(d.get("diff", ""), language="diff")

            st.markdown(f"### Final Artifact — `{selected}`")
            st.code(state.artifacts[selected])

            col_dl1, col_dl2, col_dl3 = st.columns(3)
            col_dl1.download_button(
                label=f"Download {Path(selected).name}",
                data=state.artifacts[selected].encode("utf-8"),
                file_name=Path(selected).name,
                mime="text/plain",
                use_container_width=True,
            )
            col_dl2.download_button(
                label="Download Artifacts (.zip)",
                data=_build_zip_bytes(state.artifacts),
                file_name=f"{state.mission_id}_artifacts.zip",
                mime="application/zip",
                use_container_width=True,
            )
            col_dl3.download_button(
                label="Download PR Bundle (.zip)",
                data=build_pr_bundle_zip(state),
                file_name=f"{state.mission_id}_pr_bundle.zip",
                mime="application/zip",
                use_container_width=True,
            )

    # Tab 4: RCA & Runbook
    with tab_rca:
        if state is None:
            st.info("No RCA or runbook generated yet.")
        else:
            if state.rca:
                st.subheader("Structured Root Cause Analysis")
                st.markdown(f"**Affected Resource:** `{state.rca.get('affected_resource', 'unknown')}`")
                st.markdown(f"**Root Cause:** {state.rca.get('root_cause', '')}")
                fix_cmds = state.rca.get("fix_commands") or []
                if fix_cmds:
                    st.markdown("**Fix Commands:**")
                    st.code("\n".join(str(c) for c in fix_cmds), language="bash")
                ver_cmd = state.rca.get("verification_cmd", "")
                if ver_cmd:
                    st.markdown("**Verification Command:**")
                    st.code(ver_cmd, language="bash")

                recalled = state.rca.get("recalled_incidents") or []
                if recalled:
                    with st.expander(f"Recalled Past Incidents ({len(recalled)})", expanded=False):
                        for inc in recalled:
                            st.markdown(
                                f"- **`{inc.get('mission_id')}`** (score `{inc.get('score')}`, "
                                f"method `{inc.get('method', 'memory')}`): {inc.get('root_cause')}"
                            )
                st.divider()

            if state.runbook:
                st.subheader("Runbook & Post-Mortem")
                st.markdown(state.runbook)
                st.download_button(
                    label="Download Runbook (.md)",
                    data=state.runbook.encode("utf-8"),
                    file_name=f"{state.mission_id}_runbook.md",
                    mime="text/markdown",
                )
                if api_key:
                    with st.expander("🔊 P0 Audio Briefing (bulbul:v4-flash)", expanded=False):
                        speaker_choice = st.selectbox(
                            "Verified v4 Persona Speaker",
                            sorted(VERIFIED_BULBUL_V4_SPEAKERS),
                            index=sorted(VERIFIED_BULBUL_V4_SPEAKERS).index("shubh_enhi_ads"),
                        )
                        if st.button("Generate P0 Audio Briefing"):
                            try:
                                gw_tts = SarvamGateway(api_key=api_key)
                                lang_code = "hi-IN" if state.language.lower() == "hinglish" else "en-IN"
                                wav_bytes = synthesize_p0_briefing(
                                    state.runbook[:2000],
                                    gw_tts._sarvam,
                                    language_code=lang_code,
                                    speaker=speaker_choice,
                                    enable_preprocessing=True,
                                )
                                st.audio(wav_bytes, format="audio/wav")
                            except Exception as exc:
                                st.error(f"Audio briefing failed: {exc}")
            elif not state.rca:
                st.info("No RCA or runbook generated yet.")

    # Tab 5: Ledger & Judge
    with tab_ledger:
        if state is None:
            st.info("Launch a mission to view token ledger and Meta-Judge evaluation.")
        else:
            st.subheader("Budget Utilization")
            spend = state.total_inr()
            ratio = min(1.0, spend / state.max_inr) if state.max_inr > 0 else 0.0
            st.progress(ratio, text=f"₹{spend:.5f} / ₹{state.max_inr:.2f} ({ratio * 100:.1f}%)")

            st.subheader("Per-Call Token & Cost Ledger")
            ledger_rows = [
                {
                    "agent": e.agent,
                    "model": e.model,
                    "input_tokens": e.input_tokens,
                    "cached_tokens": e.cached_tokens,
                    "output_tokens": e.output_tokens,
                    "reasoning_tokens": e.reasoning_tokens,
                    "latency_ms": e.latency_ms,
                    "estimated_inr": e.estimated_inr,
                }
                for e in state.ledger
            ]
            if ledger_rows:
                st.dataframe(ledger_rows, use_container_width=True, hide_index=True)

            if state.judge_report:
                st.subheader("Meta-Judge Evaluation (Sarvam Prism)")
                j1, j2, j3, j4 = st.columns(4)
                j1.metric("Task Success", f"{float(state.judge_report.get('task_success', 0.0)):.2f}")
                j2.metric("Needs Human Review", f"{float(state.judge_report.get('needs_human_review', 0.0)):.2f}")
                j3.metric("Responsible Agent", str(state.judge_report.get("responsible_agent", "none")))
                j4.metric("Overall Quality", f"{float(state.judge_report.get('overall_quality', 0.0)):.2f} / 4.0")
                with st.expander("Raw Judge JSON"):
                    st.code(json.dumps(state.judge_report, indent=2, ensure_ascii=False), language="json")


if __name__ == "__main__":
    main()
