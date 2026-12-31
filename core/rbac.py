"""Zero-trust RBAC role matrix for OpsForge API/UI actions.

Roles are assigned server-side through organization membership. Callers never
supply their own role: the legacy ``X-OpsForge-Role`` header is ignored.
"""

from __future__ import annotations

ROLE_PERMISSIONS = {
    "viewer": frozenset({"read", "replay"}),
    "operator": frozenset({"read", "replay", "submit", "cancel", "project_write", "export"}),
    "approver": frozenset({"read", "replay", "approve", "reject", "cancel", "export", "audit_read"}),
    "admin": frozenset({
        "read",
        "replay",
        "submit",
        "cancel",
        "approve",
        "reject",
        "project_write",
        "settings_write",
        "export",
        "member_manage",
        "audit_read",
    }),
    # The owner is the bootstrap organization administrator and may do
    # everything an admin can, including member and policy management.
    "owner": frozenset({
        "read",
        "replay",
        "submit",
        "cancel",
        "approve",
        "reject",
        "project_write",
        "settings_write",
        "export",
        "member_manage",
        "audit_read",
    }),
}

ASSIGNABLE_ROLES = frozenset({"viewer", "operator", "approver", "admin"})


def require_permission(role: str, permission: str) -> bool:
    normalized = (role or "").strip().lower()
    allowed = ROLE_PERMISSIONS.get(normalized, frozenset())
    return permission in allowed
