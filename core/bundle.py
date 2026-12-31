"""Remediation PR Bundle Exporter (.patch, ROLLBACK.md, PR_DESCRIPTION.md, audit_report.json inside .zip)."""

from __future__ import annotations

import io
import json
import zipfile

from core.state import OpsState


def build_git_patch(state: OpsState) -> str:
    """Concatenate recorded unified diffs into a single git-apply-ready .patch string."""
    if not state.diffs:
        return ""
    chunks: list[str] = []
    for entry in state.diffs:
        diff_text = str(entry.get("diff", "")).strip("\n")
        if not diff_text:
            continue
        if not diff_text.startswith("diff --git "):
            fname = str(entry.get("file", "unknown"))
            header = f"diff --git a/{fname} b/{fname}\n"
            chunks.append(header + diff_text)
        else:
            chunks.append(diff_text)
    return "\n\n".join(chunks) + ("\n" if chunks else "")


def build_rollback_md(state: OpsState) -> str:
    """Generate a concise rollback guide for remediated artifacts."""
    touched = sorted({str(d.get("file", "")) for d in state.diffs if d.get("file")})
    file_list = "\n".join(f"- `{f}`" for f in touched) if touched else "- *(no files modified)*"
    return (
        f"# Rollback Guide — `{state.mission_id}`\n\n"
        f"## Modified Files\n{file_list}\n\n"
        "## Revert via Git\n"
        "```bash\n"
        "git apply -R remediation.patch\n"
        "git status\n"
        "```\n\n"
        "## Post-Rollback Verification\n"
        "- Re-run deterministic `OF-*` scanners and CI checks.\n"
        "- Confirm active Kubernetes/cloud workloads remain healthy.\n"
    )


def build_pr_description_md(state: OpsState) -> str:
    """Generate a judge/reviewer-ready pull request description."""
    before = state.gate_history[0] if state.gate_history else {}
    after = state.gate_history[-1] if state.gate_history else {}
    touched = sorted({str(d.get("file", "")) for d in state.diffs if d.get("file")})
    files_md = "\n".join(f"- `{f}`" for f in touched) if touched else "- *(audit only — no patches applied)*"
    return (
        f"# OpsForge Remediation PR — `{state.mission_id}`\n\n"
        f"**Goal:** {state.user_goal}\n\n"
        "## Release Gate Summary\n"
        f"- **Before:** `{before.get('decision', '—')}` "
        f"(CRIT={before.get('critical_count', 0)}, HIGH={before.get('high_count', 0)})\n"
        f"- **After:** `{after.get('decision', '—')}` "
        f"(CRIT={after.get('critical_count', 0)}, HIGH={after.get('high_count', 0)})\n"
        f"- **Estimated Cost:** ₹{state.total_inr():.5f}\n"
        f"- **Secrets Redacted:** {state.total_redactions()}\n\n"
        f"## Patched Files\n{files_md}\n\n"
        "## Safety Notes\n"
        "- Generated with deterministic `OF-*` scanners and raw Sarvam Prism / Clef probability gates.\n"
        "- Any `HUMAN_REVIEW` verdict requires human SRE/security sign-off prior to merge.\n"
    )


def build_pr_bundle_zip(state: OpsState) -> bytes:
    """Package remediation.patch, ROLLBACK.md, PR_DESCRIPTION.md, audit_report.json, and final artifacts."""
    patch_text = build_git_patch(state)
    rollback_md = build_rollback_md(state)
    pr_desc_md = build_pr_description_md(state)
    audit_report = {
        "mission_id": state.mission_id,
        "user_goal": state.user_goal,
        "language": state.language,
        "cloud_target": state.cloud_target,
        "total_inr": round(state.total_inr(), 6),
        "total_redactions": state.total_redactions(),
        "gate_history": state.gate_history,
        "static_findings": state.static_findings,
        "reviewer_decisions": state.reviewer_decisions,
        "rca": state.rca,
        "judge_report": state.judge_report,
    }

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("remediation.patch", patch_text.encode("utf-8"))
        zf.writestr("ROLLBACK.md", rollback_md.encode("utf-8"))
        zf.writestr("PR_DESCRIPTION.md", pr_desc_md.encode("utf-8"))
        zf.writestr(
            "audit_report.json",
            json.dumps(audit_report, indent=2, ensure_ascii=False).encode("utf-8"),
        )
        for path in sorted(state.artifacts.keys()):
            zf.writestr(f"artifacts/{path}", state.artifacts[path].encode("utf-8"))
    return buf.getvalue()
