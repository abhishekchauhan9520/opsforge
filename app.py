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

from core.approvals import shared_approval_queue
from core.budget import shared_budget_tracker, verify_access_code
from core.bundle import build_pr_bundle_zip
from core.client import SarvamGateway
from core.gate import INDIC_CONFIDENCE_NOTE
from core.github_loader import fetch_public_github_repo
from core.memory import IncidentMemory
from core.modalities import ModalityRegistry
from core.optional_adapters import MayuraAdapter, build_optional_adapters
from core.orchestrator import iter_mission, load_mission, request_cancellation
from core.providers import ProviderGatewayAdapter, ProviderRegistry
from core.state import OpsState, TraceEvent
from core.tools import neutralize_prompt_injection, redact_sensitive_text, scan_all_artifacts
from core.ui_state import PRIMARY_VIEWS, normalize_view, provider_status_summary
from core.voice import VERIFIED_BULBUL_V4_SPEAKERS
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
    min-height: 72px;
    height: 72px;
    box-sizing: border-box;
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
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .ops-badge-block { color: #f87171; font-weight: 700; }
  .ops-badge-review { color: #fbbf24; font-weight: 700; }
  .ops-badge-approve { color: #4ade80; font-weight: 700; }

  /* Remove Streamlit host chrome and keep operator navigation compact. */
  [data-testid="stAppToolbar"],
  [data-testid="stDecoration"] { display: none !important; }
  [data-testid="stMainMenu"] { display: none !important; }
  [data-testid="stHeader"] { height: 0 !important; }
  [data-testid="stStatusWidget"] { display: none !important; }

  /* Stable navigation and KPI rendering at split-pane widths. */
  [data-testid="stSidebar"] [role="radiogroup"] { min-height: 320px; }
  [data-testid="stSidebar"] [role="radio"] { min-height: 32px; }
  [data-testid="stSidebar"] [data-testid="stExpander"] { min-width: 0; }
  [data-testid="stSidebar"] .stCaptionContainer { overflow-wrap: anywhere; }
  [data-testid="column"] { min-width: 0; }
  [data-testid="stMetric"] { min-height: 72px; }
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
    autonomy_level: str = "L2",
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
    state.autonomy_level = autonomy_level
    return state


def main() -> None:
    access_code_required = bool(os.getenv("OPSFORGE_ACCESS_CODE", "").strip())
    if access_code_required:
        if not st.session_state.get("ops_authenticated", False):
            st.title("OpsForge — Operator Sign-In")
            supplied = st.text_input("Access code", type="password", key="ops_access_code_input")
            if st.button("Unlock OpsForge", type="primary"):
                if verify_access_code(supplied):
                    st.session_state.ops_authenticated = True
                    st.rerun()
                else:
                    st.error("Invalid access code")
                    st.stop()
            st.stop()

    if "ops_state" not in st.session_state:
        st.session_state.ops_state = None
    if "ops_status" not in st.session_state:
        st.session_state.ops_status = "Idle"

    api_key = _resolve_api_key()
    registry = ProviderRegistry.create_default(include_sarvam=bool(api_key))

    if "ops_ui_view" not in st.session_state:
        st.session_state.ops_ui_view = "Overview"
    if "ops_ui_project" not in st.session_state:
        st.session_state.ops_ui_project = ""
    if "ops_ui_mission" not in st.session_state:
        st.session_state.ops_ui_mission = ""

    # Resolve navigation before rendering any page chrome. This prevents stale
    # headers and avoids mounting secondary-view widgets after Overview tabs.
    with st.sidebar:
        st.header("Navigation")
        selected_view = st.radio(
            "OpsForge",
            PRIMARY_VIEWS,
            index=PRIMARY_VIEWS.index(normalize_view(st.session_state.ops_ui_view)),
            label_visibility="collapsed",
            key="ops_ui_navigation",
        )
        st.session_state.ops_ui_view = normalize_view(selected_view)

    active_view = normalize_view(st.session_state.ops_ui_view)

    # Header
    st.title("OpsForge — Mission Control")
    st.caption("Local-first, provider-independent multi-agent AI DevOps control plane.")
    view_col, provider_col = st.columns([3, 2])
    with view_col:
        st.caption(f"Active view: **{st.session_state.ops_ui_view}**")
    with provider_col:
        provider_names = ", ".join(row["name"] for row in provider_status_summary(registry))
        st.caption(f"Configured providers: **{provider_names or 'none'}**")

    # Sidebar — provider, mission controls, and modalities
    with st.sidebar:
        st.divider()
        st.header("Provider Status")
        provider_rows = provider_status_summary(registry)
        for row in provider_rows:
            label = f"{row['name']} · {row['health_status']}"
            st.markdown(f"**{label}**")
            st.caption(", ".join(row["capabilities"]) or "no capabilities")

        st.divider()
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
            if audio_clip is not None:
                if st.button("Transcribe Voice Input", width="stretch"):
                    if not api_key:
                        st.warning("Voice plane requires SARVAM_API_KEY. Configure it to enable voice.")
                    else:
                        try:
                            gw_v = SarvamGateway(api_key=api_key, budget_tracker=shared_budget_tracker())
                            raw_audio = audio_clip.getvalue()
                            if voice_mode.startswith("Command"):
                                res = gw_v.stt(
                                    audio_bytes=raw_audio,
                                    mode="codemix",
                                    include_word_timestamps=True,
                                )
                                voice_cmd_text = res["transcript"]
                                st.session_state["last_voice_transcript"] = voice_cmd_text
                                st.success(f"saaras:v4: {voice_cmd_text}")
                            else:
                                res = gw_v.dictate(
                                    audio_bytes=raw_audio,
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
                st.caption(
                    "Zero-trust step 2 — review, correct, and explicitly confirm before the "
                    "transcript can become a mission. Confirmed text is redacted and "
                    "injection-neutralized; it still cannot bypass the Prism+Clef gate."
                )
                reviewed_text = st.text_area(
                    "Transcript (editable before confirm)",
                    value=voice_cmd_text,
                    height=100,
                    key="ops_voice_review",
                )
                if st.button("Confirm transcript for mission use", width="stretch"):
                    redacted_text, redactions = redact_sensitive_text(reviewed_text)
                    safe_text, neutralized = neutralize_prompt_injection(redacted_text)
                    st.session_state["ops_confirmed_transcript"] = safe_text
                    st.success(
                        f"Transcript confirmed "
                        f"({redactions} redaction(s), {neutralized} injection line(s) neutralized). "
                        "Select how to use it below, then launch the mission."
                    )
                if st.session_state.get("ops_confirmed_transcript"):
                    st.radio(
                        "Use confirmed transcript as",
                        ["Mission goal", "Mission input (logs/context)", "Discard"],
                        key="ops_voice_use",
                    )

        with st.expander("📄 Document Intelligence (sarvam-vision)", expanded=False):
            st.caption("Parse an uploaded runbook or incident document; attach it as mission input.")
            doc_file = st.file_uploader(
                "Upload document (PDF, DOCX, PNG, JPG, TIFF)",
                type=["pdf", "docx", "png", "jpg", "jpeg", "tiff"],
            )
            if doc_file is not None and st.button("Parse with Sarvam Vision", width="stretch"):
                if not api_key:
                    st.warning("Document AI requires SARVAM_API_KEY. Configure it to enable parsing.")
                else:
                    try:
                        _, docai_adapter = build_optional_adapters(api_key)
                        result = docai_adapter.parse(doc_file.getvalue(), doc_file.name, output_format="md")
                        if result.status != "SUCCESS":
                            st.error(f"Document AI parse failed: {result.payload.get('reason', result.payload)}")
                        else:
                            parsed_text = docai_adapter.fetch_output_text(result.payload.get("download", {}))
                            st.session_state["ops_docai_text"] = parsed_text
                            st.success(f"Parsed {doc_file.name} → {len(parsed_text)} characters of text.")
                    except Exception as exc:
                        st.error(f"Document AI parse failed: {exc}")

            parsed_preview = str(st.session_state.get("ops_docai_text", ""))
            if parsed_preview:
                with st.expander(f"Parsed Document Preview ({len(parsed_preview)} chars)", expanded=False):
                    st.markdown(parsed_preview[:3000])
                if st.button("Attach parsed runbook to next mission", width="stretch"):
                    st.session_state["ops_docai_attached"] = True
                    st.success("Parsed runbook will be attached as input to the next mission you launch.")

        language = st.radio("Output Language", ["English", "Hinglish"], horizontal=True)
        st.session_state["ops_lang"] = language
        cloud_target = st.selectbox("Cloud Target", ["AWS", "GCP", "Azure", "K8s"], index=0)

        st.subheader("Guardrails")
        max_inr = st.slider("Max INR Budget (₹)", min_value=1.0, max_value=15.0, value=5.0, step=0.5)
        max_rounds = st.slider("Max Remediation Rounds", min_value=1, max_value=3, value=3, step=1)
        autonomy_level = st.selectbox(
            "Autonomy Level",
            ["L0", "L1", "L2", "L3"],
            index=2,
            help=(
                "L0/L1: read-only — mutations are policy-blocked. "
                "L2: isolated scoped changes permitted. "
                "L3: mutations require explicit approval in the Approvals view."
            ),
        )

        state_for_controls = st.session_state.ops_state
        mission_running = st.session_state.ops_status == "Running"
        col_launch, col_cancel, col_reset = st.columns(3)
        launch_clicked = col_launch.button(
            "Launch Mission",
            type="primary",
            width="stretch",
            disabled=mission_running,
            help="A mission is already running" if mission_running else None,
        )
        cancel_clicked = col_cancel.button(
            "Cancel",
            type="secondary",
            width="stretch",
            disabled=not mission_running or state_for_controls is None,
        )
        reset_clicked = col_reset.button("Reset", width="stretch")

    if cancel_clicked:
        state_for_cancel = st.session_state.ops_state
        if state_for_cancel is not None:
            request_cancellation(state_for_cancel, "cancelled by operator from Mission Control")
            st.session_state.ops_status = "Cancelled"
            st.rerun()

    if reset_clicked:
        st.session_state.ops_state = None
        st.session_state.ops_status = "Idle"
        st.rerun()

    active_view = normalize_view(st.session_state.ops_ui_view)

    # Secondary pages are isolated from the mission workspace. They must not
    # inherit the Overview KPI ribbon or the five execution tabs.
    state: OpsState | None = st.session_state.ops_state
    if active_view != "Overview":
        if active_view == "Projects":
            st.divider()
            st.subheader("Projects")
            from core.sqlite_memory import SQLiteMemory

            projects_store = SQLiteMemory(os.getenv("OPSFORGE_DB", "opsforge.db"))
            project_name = st.text_input("Project Name", key="ops_project_name")
            repository_scope = st.text_input("Repository / Scope", value=".", key="ops_project_scope")
            if st.button("Create / Update Project", type="primary"):
                name = project_name.strip()
                if not name:
                    st.error("Project name is required.")
                else:
                    project_id = name.lower().replace(" ", "-")
                    projects_store.upsert_project(
                        project_id,
                        name,
                        {"repository_scope": repository_scope.strip() or "."},
                    )
                    st.success(f"Saved project `{project_id}`.")
                    st.rerun()

            projects = projects_store.list_projects()
            if projects:
                st.dataframe(projects, width="stretch", hide_index=True)
                selected_project = st.selectbox(
                    "Delete Project",
                    [project["project_id"] for project in projects],
                    key="ops_project_delete_select",
                )
                if st.button("Delete Selected Project", type="secondary"):
                    if projects_store.delete_project(selected_project):
                        st.success(f"Deleted project `{selected_project}`.")
                        st.rerun()
                    else:
                        st.error("Project is referenced by missions/incidents and cannot be deleted.")
            else:
                st.info("No projects yet. Create one above.")
        elif active_view == "Missions":
            st.divider()
            st.subheader("Mission Registry")
            from core.mission_queue import MissionQueue

            mission_queue = MissionQueue(os.getenv("OPSFORGE_DB", "opsforge.db"))
            queued_jobs = mission_queue.list(limit=100)
            if queued_jobs:
                st.caption("Queued/API jobs")
                st.dataframe(
                    [{"mission_id": job["mission_id"], "status": job["status"], "lifecycle": job["lifecycle_state"], "updated": job["updated_utc"]} for job in queued_jobs],
                    width="stretch",
                    hide_index=True,
                )

            mission_files = sorted(Path("runs").glob("mission_*.json")) if Path("runs").exists() else []
            if not mission_files:
                st.info("No persisted missions found. Launch a mission to create one.")
            else:
                names = [path.stem for path in mission_files]
                selected_name = st.selectbox("Saved Mission", names, key="ops_mission_select")
                selected_path = mission_files[names.index(selected_name)]
                try:
                    snapshot = json.loads(selected_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    st.error(f"Could not read the mission snapshot: {exc}")
                    snapshot = None
                if isinstance(snapshot, dict):
                    ledger = snapshot.get("ledger") or []
                    spend = sum(float(entry.get("estimated_inr", 0.0)) for entry in ledger if isinstance(entry, dict))
                    m1, m2, m3, m4 = st.columns(4)
                    m1.metric("Lifecycle", str(snapshot.get("lifecycle_state", "—")))
                    m2.metric("Spend (₹)", f"₹{spend:.4f}")
                    m3.metric("Findings", len(snapshot.get("static_findings") or []))
                    m4.metric("Trace Events", len(snapshot.get("trace") or []))
                    st.caption(f"Goal: {str(snapshot.get('user_goal', ''))[:200]}")
                    if st.button("Load Mission into Workspace", key="ops_load_mission", type="primary"):
                        try:
                            loaded = load_mission(selected_path)
                        except (ValueError, OSError, json.JSONDecodeError) as exc:
                            st.error(f"Failed to load mission: {exc}")
                        else:
                            st.session_state.ops_state = loaded
                            st.session_state.ops_status = loaded.lifecycle_state
                            st.session_state.ops_ui_view = "Overview"
                            st.rerun()
        elif active_view == "Approvals":
            st.divider()
            st.subheader("Approval Queue")
            approval_queue = shared_approval_queue()
            pending_requests = approval_queue.pending()
            if not pending_requests:
                st.info("No pending approvals. L3/production operations and scoped mutations that require operator sign-off appear here.")
            else:
                for req in pending_requests:
                    scope = ", ".join(json.loads(req.get("scope_json", "[]")))
                    evidence = "; ".join(json.loads(req.get("validation_evidence_json", "[]"))) or "—"
                    with st.container(border=True):
                        st.markdown(f"**`{req['operation']}`** — mission `{req['mission_id']}` ({req['autonomy_level']}, {req['risk_class']})")
                        st.caption(f"Scope: {scope} | Created: {req.get('created_utc', '')}")
                        st.caption(f"Evidence: {evidence[:300]}")
                        col_approve, col_reject, col_reason = st.columns([1, 1, 3])
                        decision_reason = col_reason.text_input("Decision note", key=f"approval-reason-{req['request_id']}", placeholder="Optional")
                        if col_approve.button("Approve", key=f"approve-{req['request_id']}", type="primary"):
                            approval_queue.decide(req["request_id"], "approved", decision_reason or "approved via Mission Control")
                            st.rerun()
                        if col_reject.button("Reject", key=f"reject-{req['request_id']}"):
                            approval_queue.decide(req["request_id"], "rejected", decision_reason or "rejected via Mission Control")
                            st.rerun()
        elif active_view == "Evidence":
            st.divider()
            st.subheader("Evidence Browser")
            if state is None:
                st.info("No evidence for an active mission.")
            else:
                st.write(f"Trace events: {len(state.trace)}")
                st.write(f"Artifacts: {len(state.artifacts)}")
                st.write(f"Gate history: {len(state.gate_history)}")
        elif active_view == "Memory":
            st.divider()
            st.subheader("Memory & Knowledge")
            memory = IncidentMemory(runs_dir="runs")
            records = memory.load_records()
            if not records:
                st.info("No incident memory yet. Missions that produce a structured RCA populate this view automatically (all content redacted).")
            else:
                st.dataframe(records, width="stretch", hide_index=True)
        elif active_view == "Providers":
            st.divider()
            st.subheader("Provider Settings")
            st.dataframe(provider_status_summary(registry), width="stretch", hide_index=True)
        elif active_view == "Budget & Usage":
            st.divider()
            st.subheader("Budget & Usage")
            if state is None:
                st.info("No active mission usage.")
            else:
                st.metric("Estimated Hosted Spend", f"₹{state.total_inr():.5f}")
                st.metric("Mission Limit", f"₹{state.max_inr:.2f}")
        elif active_view == "Audit":
            st.divider()
            st.subheader("Audit History")
            if state is None:
                st.info("No audit events.")
            else:
                st.dataframe([{"step": ev.step, "agent": ev.agent, "action": ev.action, "status": ev.status, "note": ev.note} for ev in state.trace], width="stretch", hide_index=True)
        elif active_view == "Settings":
            st.divider()
            st.subheader("Deployment & Provider Settings")
            st.caption("Hosted inference requires explicit provider configuration. Secrets are never displayed or accepted here.")
            settings_rows = [
                {"setting": "SARVAM_API_KEY", "status": "configured" if bool(api_key) else "missing"},
                {"setting": "OPSFORGE_ACCESS_CODE", "status": "configured" if bool(os.getenv("OPSFORGE_ACCESS_CODE", "")) else "disabled"},
                {"setting": "OPSFORGE_DB", "status": os.getenv("OPSFORGE_DB", "opsforge.db")},
                {"setting": "OPSFORGE_AUDIT_LOG", "status": os.getenv("OPSFORGE_AUDIT_LOG", "runs/audit.jsonl")},
                {"setting": "OPSFORGE_DAILY_INR_CAP", "status": os.getenv("OPSFORGE_DAILY_INR_CAP", "50.00")},
                {"setting": "OPSFORGE_ALLOW_HOST_TOOLS", "status": "enabled" if os.getenv("OPSFORGE_ALLOW_HOST_TOOLS", "0") in {"1", "true", "yes", "on"} else "disabled"},
            ]
            st.dataframe(settings_rows, width="stretch", hide_index=True)
        st.stop()

    kpi_placeholder = st.empty()
    _render_kpi_strip(kpi_placeholder, state, st.session_state.ops_status)

    tab_trace, tab_gate, tab_artifacts, tab_rca, tab_ledger = st.tabs(
        ["Live Trace", "Security Gate", "Artifacts & Diffs", "RCA & Runbook", "Ledger & Judge"]
    )

    if launch_clicked:
        if not api_key:
            st.caption("Running with local/no-op provider; hosted inference, voice, and Sarvam decisions are unavailable.")

        # Voice transcript (explicitly confirmed + redacted + neutralized) feeds the mission.
        voice_use = str(st.session_state.get("ops_voice_use", "Discard"))
        confirmed_transcript = str(st.session_state.get("ops_confirmed_transcript", ""))
        if confirmed_transcript and voice_use != "Discard":
            if voice_use.startswith("Mission goal"):
                if preset_label == "Custom Input":
                    custom_goal = confirmed_transcript
                    st.caption(
                        f"Using confirmed voice transcript as mission goal ({len(confirmed_transcript)} chars)."
                    )
                else:
                    st.caption(
                        "Voice transcript as goal applies to the 'Custom Input' preset; ignoring for this preset."
                    )
            else:
                custom_input = (
                    f"{custom_input}\n\n--- VOICE TRANSCRIPT (confirmed) ---\n{confirmed_transcript}"
                    if custom_input.strip()
                    else confirmed_transcript
                )
                st.caption(
                    f"Attaching confirmed voice transcript as mission input ({len(confirmed_transcript)} chars)."
                )

        # Attach the parsed runbook (Document AI) when the operator opted in.
        if st.session_state.get("ops_docai_attached") and st.session_state.get("ops_docai_text"):
            docai_text = str(st.session_state["ops_docai_text"])
            custom_input = (
                f"{custom_input}\n\n--- PARSED RUNBOOK (Sarvam Vision) ---\n{docai_text}"
                if custom_input.strip()
                else docai_text
            )
            st.caption(f"Attaching parsed runbook ({len(docai_text)} chars) as mission input.")

        if preset_label == "Public GitHub Repo URL":
            try:
                loaded_artifacts = fetch_public_github_repo(github_url)
            except Exception as exc:
                st.error(f"Failed to load public GitHub repo: {exc}")
                loaded_artifacts = None
            state = None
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
                preset_label, language, cloud_target, max_inr, max_rounds, custom_goal, custom_input,
                autonomy_level=autonomy_level,
            )

        if state is None:
            st.stop()
        st.session_state.ops_state = state
        st.session_state.ops_status = "Running"
        _render_kpi_strip(kpi_placeholder, state, "Running")

        gateway = ProviderGatewayAdapter(registry.get("sarvam") or registry.get("noop"))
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
                st.dataframe(filtered, width="stretch", hide_index=True)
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
                width="stretch",
            )
            col_dl2.download_button(
                label="Download Artifacts (.zip)",
                data=_build_zip_bytes(state.artifacts),
                file_name=f"{state.mission_id}_artifacts.zip",
                mime="application/zip",
                width="stretch",
            )
            col_dl3.download_button(
                label="Download PR Bundle (.zip)",
                data=build_pr_bundle_zip(state),
                file_name=f"{state.mission_id}_pr_bundle.zip",
                mime="application/zip",
                width="stretch",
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
                                gw_tts = SarvamGateway(api_key=api_key, budget_tracker=shared_budget_tracker())
                                lang_code = "hi-IN" if state.language.lower() == "hinglish" else "en-IN"
                                wav_bytes = gw_tts.tts(
                                    text=state.runbook[:2000],
                                    language_code=lang_code,
                                    speaker=speaker_choice,
                                    enable_preprocessing=True,
                                )
                                st.audio(wav_bytes, format="audio/wav")
                            except Exception as exc:
                                st.error(f"Audio briefing failed: {exc}")

                    with st.expander("🌐 Translate Runbook (mayura:v1)", expanded=False):
                        target_lang = st.selectbox(
                            "Target Language",
                            ["hi-IN", "bn-IN", "ta-IN", "te-IN", "mr-IN", "gu-IN", "kn-IN", "pa-IN", "ml-IN", "od-IN"],
                        )
                        st.caption(
                            f"Translates the first {MayuraAdapter.MAX_INPUT_CHARS} characters "
                            f"(mayura:v1 input limit per the Sarvam translate API)."
                        )
                        if st.button("Translate Runbook"):
                            try:
                                mayura_adapter, _ = build_optional_adapters(api_key)
                                result = mayura_adapter.translate(
                                    state.runbook[: MayuraAdapter.MAX_INPUT_CHARS],
                                    "auto",
                                    target_lang,
                                )
                                if result.status == "SUCCESS":
                                    translated = result.payload["translated_text"]
                                    st.markdown(f"**Translation ({target_lang}):**")
                                    st.markdown(translated)
                                    st.download_button(
                                        label="Download Translation (.txt)",
                                        data=translated.encode("utf-8"),
                                        file_name=f"{state.mission_id}_runbook_{target_lang}.txt",
                                        mime="text/plain",
                                    )
                                else:
                                    st.error(f"Translation unavailable: {result.payload.get('reason', result.payload)}")
                            except Exception as exc:
                                st.error(f"Translation failed: {exc}")
            elif not state.rca:
                st.info("No RCA or runbook generated yet.")

    active_view = normalize_view(st.session_state.ops_ui_view)

    if active_view == "Overview":
        st.divider()
        st.subheader("Mission Overview")
        if state is None:
            st.info("No active mission. Launch a mission or load a saved mission.")
        else:
            overview_cols = st.columns(4)
            overview_cols[0].metric("Lifecycle", state.lifecycle_state)
            overview_cols[1].metric("Artifacts", len(state.artifacts))
            overview_cols[2].metric("Findings", len(state.static_findings))
            overview_cols[3].metric("Evidence", len(state.evidence_refs))

    elif active_view == "Projects":
        st.stop()

    elif active_view == "Missions":
        st.divider()
        st.subheader("Mission Registry")
        mission_files = sorted(Path("runs").glob("mission_*.json")) if Path("runs").exists() else []
        if not mission_files:
            st.info("No persisted missions found. Launch a mission to create one.")
        else:
            names = [path.stem for path in mission_files]
            selected_name = st.selectbox("Saved Mission", names, key="ops_mission_select")
            st.session_state.ops_ui_mission = selected_name
            selected_path = mission_files[names.index(selected_name)]
            try:
                snapshot = json.loads(selected_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                st.error(f"Could not read the mission snapshot: {exc}")
                snapshot = None

            if isinstance(snapshot, dict):
                ledger = snapshot.get("ledger") or []
                spend = sum(
                    float(entry.get("estimated_inr", 0.0)) for entry in ledger if isinstance(entry, dict)
                )
                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Lifecycle", str(snapshot.get("lifecycle_state", "—")))
                m2.metric("Spend (₹)", f"{spend:.4f}")
                m3.metric("Findings", len(snapshot.get("static_findings") or []))
                m4.metric("Trace Events", len(snapshot.get("trace") or []))
                st.caption(f"Goal: {str(snapshot.get('user_goal', ''))[:200]}")
                if st.button("Load Mission into Workspace", key="ops_load_mission", type="primary"):
                    try:
                        loaded = load_mission(selected_path)
                    except (ValueError, OSError, json.JSONDecodeError) as exc:
                        st.error(f"Failed to load mission: {exc}")
                    else:
                        st.session_state.ops_state = loaded
                        st.session_state.ops_status = loaded.lifecycle_state
                        st.success(
                            f"Loaded mission `{loaded.mission_id}`. The workspace tabs "
                            "now display this mission."
                        )
                        st.rerun()

    elif active_view == "Approvals":
        st.divider()
        st.subheader("Approval Queue")
        approval_queue = shared_approval_queue()
        pending_requests = approval_queue.pending()
        if not pending_requests:
            st.info(
                "No pending approvals. L3/production operations and scoped mutations "
                "that require operator sign-off appear here."
            )
        else:
            for req in pending_requests:
                scope = ", ".join(json.loads(req.get("scope_json", "[]")))
                evidence = "; ".join(json.loads(req.get("validation_evidence_json", "[]"))) or "—"
                with st.container(border=True):
                    st.markdown(
                        f"**`{req['operation']}`** — mission `{req['mission_id']}` "
                        f"({req['autonomy_level']}, {req['risk_class']})"
                    )
                    st.caption(f"Scope: {scope} | Created: {req.get('created_utc', '')}")
                    st.caption(f"Evidence: {evidence[:300]}")
                    col_approve, col_reject, col_reason = st.columns([1, 1, 3])
                    decision_reason = col_reason.text_input(
                        "Decision note", key=f"approval-reason-{req['request_id']}", placeholder="Optional"
                    )
                    if col_approve.button("Approve", key=f"approve-{req['request_id']}", type="primary"):
                        approval_queue.decide(req["request_id"], "approved", decision_reason or "approved via Mission Control")
                        st.rerun()
                    if col_reject.button("Reject", key=f"reject-{req['request_id']}"):
                        approval_queue.decide(req["request_id"], "rejected", decision_reason or "rejected via Mission Control")
                        st.rerun()

        decided = approval_queue.recent_decisions(limit=10)
        if decided:
            st.divider()
            st.subheader("Recent Decisions")
            st.dataframe(
                [
                    {
                        "request": row["request_id"],
                        "operation": row["operation"],
                        "status": row["status"],
                        "decided_utc": row.get("decided_utc", ""),
                        "reason": row.get("decision_reason", ""),
                    }
                    for row in decided
                ],
                width="stretch",
                hide_index=True,
            )

    elif active_view == "Evidence":
        st.divider()
        st.subheader("Evidence Browser")
        if state is None:
            st.info("No evidence for an active mission.")
        else:
            st.write(f"Trace events: {len(state.trace)}")
            st.write(f"Artifacts: {len(state.artifacts)}")
            st.write(f"Gate history: {len(state.gate_history)}")

    elif active_view == "Memory":
        st.divider()
        st.subheader("Memory & Knowledge")
        memory = IncidentMemory(runs_dir="runs")
        records = memory.load_records()
        if not records:
            st.info(
                "No incident memory yet. Missions that produce a structured RCA "
                "populate this view automatically (all content redacted)."
            )
        else:
            st.dataframe(
                [
                    {
                        "mission_id": rec.get("mission_id", ""),
                        "affected_resource": rec.get("affected_resource", ""),
                        "root_cause": rec.get("root_cause", ""),
                        "fix_commands": "; ".join(rec.get("fix_commands", []))[:200],
                    }
                    for rec in records
                ],
                width="stretch",
                hide_index=True,
            )
            st.divider()
            recall_query = st.text_input(
                "Recall similar incidents",
                key="ops_memory_query",
                placeholder="e.g. OOMKilled payments worker",
            )
            if recall_query.strip():
                recalled = memory.find_similar(recall_query, gateway=None, top_k=5, min_score=0.55)
                if not recalled:
                    st.info("No similar incidents recalled for this query.")
                for inc in recalled:
                    st.markdown(
                        f"- **`{inc.get('mission_id')}`** (score `{inc.get('score')}`, "
                        f"method `{inc.get('method', 'keyword')}`): {inc.get('root_cause')}"
                    )

    elif active_view == "Providers":
        st.divider()
        st.subheader("Provider Settings")
        st.dataframe(provider_status_summary(registry), width="stretch", hide_index=True)

        st.subheader("Optional Modalities")
        modality_rows = [
            {
                "modality": item.name,
                "provider": item.provider,
                "model": item.model,
                "enabled": item.enabled,
                "reason": item.reason,
            }
            for item in ModalityRegistry(sarvam_api_key=api_key).status()
        ]
        st.dataframe(modality_rows, width="stretch", hide_index=True)

    elif active_view == "Budget & Usage":
        st.divider()
        st.subheader("Budget & Usage")
        if state is None:
            st.info("No active mission usage.")
        else:
            st.metric("Estimated Hosted Spend", f"₹{state.total_inr():.5f}")
            st.metric("Mission Limit", f"₹{state.max_inr:.2f}")

    elif active_view == "Audit":
        st.divider()
        st.subheader("Audit History")
        from core.audit import shared_audit_log

        audit_log = shared_audit_log()
        verification = audit_log.verify()
        if verification["valid"]:
            st.success(f"Hash chain verified — {verification['records']} records")
        else:
            st.error(
                f"Hash-chain integrity failure at line {verification['first_bad_line']}: "
                f"{verification['reason']}"
            )

        audit_records = audit_log.records(limit=100)
        if audit_records:
            st.dataframe(
                [
                    {
                        "sequence": record.get("sequence"),
                        "timestamp": record.get("timestamp"),
                        "event": record.get("event"),
                        "actor": record.get("actor"),
                        "hash": str(record.get("record_hash", ""))[:16],
                    }
                    for record in audit_records
                ],
                width="stretch",
                hide_index=True,
            )
        elif state is not None:
            st.dataframe(
                [{"step": ev.step, "agent": ev.agent, "action": ev.action, "status": ev.status, "note": ev.note} for ev in state.trace],
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("No audit events.")

    elif active_view == "Settings":
        st.stop()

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
                st.dataframe(ledger_rows, width="stretch", hide_index=True)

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
