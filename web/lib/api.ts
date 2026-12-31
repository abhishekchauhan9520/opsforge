export const API_BASE = process.env.NEXT_PUBLIC_OPSFORGE_API ?? "";

export type OpsForgeRole = "viewer" | "operator" | "approver" | "admin" | "owner";

export type Principal = {
  user_id: string;
  email: string;
  display_name: string;
  org_id: string;
  org_slug: string;
  role: OpsForgeRole;
  auth_method: string;
};

export type AuthStatus = {
  auth_mode: "session" | "oidc" | "dev";
  authenticated: boolean;
  bootstrap_required: boolean;
  principal: Principal | null;
};

export async function apiFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const response = await fetch(`${API_BASE}${input}`, {
    credentials: "include",
    cache: "no-store",
    ...init,
  });
  if (
    response.status === 401 &&
    typeof window !== "undefined" &&
    !input.startsWith("/api/auth/")
  ) {
    window.dispatchEvent(new Event("opsforge:unauthorized"));
  }
  return response;
}

export async function authFetch(input: string, init: RequestInit = {}): Promise<Response> {
  return apiFetch(input, init);
}

async function apiError(response: Response, fallback: string): Promise<Error> {
  let detail = "";
  try {
    const body = await response.clone().json() as { detail?: unknown };
    if (typeof body.detail === "string") detail = body.detail;
    else if (Array.isArray(body.detail)) detail = body.detail.map((item) => {
      if (item && typeof item === "object" && "msg" in item) return String((item as { msg: unknown }).msg);
      return String(item);
    }).join("; ");
  } catch {
    const text = await response.clone().text();
    if (text) detail = text.slice(0, 160);
  }
  return new Error(detail ? `${fallback}: ${detail}` : `${fallback} (${response.status})`);
}

export function mutationHeaders(contentType = true, extra: Record<string, string> = {}): HeadersInit {
  return {
    ...(contentType ? { "Content-Type": "application/json" } : {}),
    ...extra,
  };
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------
export async function getAuthStatus(): Promise<AuthStatus> {
  const response = await apiFetch("/api/auth/status");
  if (!response.ok) throw await apiError(response, "Authentication status failed");
  return response.json();
}

export async function login(orgSlug: string, email: string, password: string): Promise<Principal> {
  const response = await apiFetch("/api/auth/login", {
    method: "POST",
    headers: mutationHeaders(),
    body: JSON.stringify({ org_slug: orgSlug, email, password }),
  });
  if (!response.ok) throw await apiError(response, "Sign in failed");
  return (await response.json()).principal as Principal;
}

export async function bootstrap(
  orgName: string,
  orgSlug: string,
  email: string,
  password: string,
  displayName = "",
): Promise<Principal> {
  const response = await apiFetch("/api/auth/bootstrap", {
    method: "POST",
    headers: mutationHeaders(),
    body: JSON.stringify({
      org_name: orgName,
      org_slug: orgSlug,
      email,
      password,
      display_name: displayName,
    }),
  });
  if (!response.ok) throw await apiError(response, "Organization setup failed");
  return (await response.json()).principal as Principal;
}

export async function logout(): Promise<void> {
  await apiFetch("/api/auth/logout", { method: "POST" });
}

// ---------------------------------------------------------------------------
// Missions and operations
// ---------------------------------------------------------------------------
export type MissionPayload = {
  mission_id: string;
  user_goal: string;
  language: string;
  cloud_target: string;
  raw_input: string;
  max_inr: number;
  autonomy_level: string;
};

export type MissionJob = {
  mission_id: string;
  status: string;
  lifecycle_state: string;
  updated_utc: string;
  spend_inr?: number;
  trace_events?: number;
  findings?: number;
};

export async function submitMission(payload: MissionPayload, idempotencyKey?: string): Promise<MissionJob> {
  const response = await apiFetch("/api/missions", {
    method: "POST",
    headers: mutationHeaders(true, idempotencyKey ? { "Idempotency-Key": idempotencyKey } : {}),
    body: JSON.stringify(payload),
  });
  if (!response.ok) throw await apiError(response, "Mission submission failed");
  return response.json();
}

export async function getMissions(): Promise<MissionJob[]> {
  const response = await apiFetch("/api/missions");
  if (!response.ok) throw await apiError(response, "Mission list failed");
  return (await response.json()).missions ?? [];
}

export type BudgetSummary = {
  daily_spend_inr: number;
  daily_reserved_inr: number;
  daily_remaining_inr: number | null;
  daily_cap_inr: number | null;
  per_mission_cap_inr: number | null;
  worker_step_cap: number | null;
  active_policy_count: number;
  historical_mission_spend_inr: number;
  historical_mission_count: number;
  scope: string;
  budget_scope: "organization";
};

export type BudgetPolicy = {
  id: string;
  name: string;
  daily_cap_inr: number;
  per_mission_cap_inr: number;
  worker_step_cap: number;
  is_active: boolean;
  created_at: string;
};

export type BudgetPolicyInput = {
  name: string;
  daily_cap_inr: number;
  per_mission_cap_inr: number;
  worker_step_cap: number;
  is_active: boolean;
};

export type BudgetPolicyList = {
  policies: BudgetPolicy[];
  effective: {
    daily_cap_inr: number;
    per_mission_cap_inr: number;
    worker_step_cap: number;
    policy_count: number;
  } | null;
  migration_required: boolean;
};

export async function getBudget(): Promise<BudgetSummary> {
  const response = await apiFetch("/api/budget");
  if (!response.ok) throw await apiError(response, "Budget summary failed");
  return response.json();
}

export async function getBudgetPolicies(): Promise<BudgetPolicyList> {
  const response = await apiFetch("/api/budget/policies");
  if (!response.ok) throw await apiError(response, "Budget policies failed");
  return response.json();
}

export async function createBudgetPolicy(payload: BudgetPolicyInput): Promise<BudgetPolicy> {
  const response = await apiFetch("/api/budget/policies", {
    method: "POST",
    headers: mutationHeaders(),
    body: JSON.stringify(payload),
  });
  if (!response.ok) throw await apiError(response, "Budget policy creation failed");
  return (await response.json()).policy;
}

export async function updateBudgetPolicy(
  policyId: string,
  payload: BudgetPolicyInput,
): Promise<BudgetPolicy> {
  const response = await apiFetch("/api/budget/policies/" + encodeURIComponent(policyId), {
    method: "PUT",
    headers: mutationHeaders(),
    body: JSON.stringify(payload),
  });
  if (!response.ok) throw await apiError(response, "Budget policy update failed");
  return (await response.json()).policy;
}

export async function deactivateBudgetPolicy(policyId: string): Promise<void> {
  const response = await apiFetch("/api/budget/policies/" + encodeURIComponent(policyId), {
    method: "DELETE",
    headers: mutationHeaders(false),
  });
  if (!response.ok) throw await apiError(response, "Budget policy deactivation failed");
}

export async function getAudit(): Promise<{verification: Record<string, unknown>; records: Array<Record<string, unknown>>}> {
  const response = await apiFetch("/api/audit");
  if (!response.ok) throw await apiError(response, "Audit summary failed");
  return response.json();
}

export async function searchMemory(query: string): Promise<{query: string; results: Array<Record<string, unknown>>}> {
  const params = new URLSearchParams({ query, limit: "10" });
  const response = await apiFetch(`/api/memory/search?${params.toString()}`);
  if (!response.ok) throw await apiError(response, "Memory search failed");
  return response.json();
}

export type ApprovalRequest = {
  request_id: string;
  mission_id: string;
  operation: string;
  scope_json: string;
  autonomy_level: string;
  risk_class: string;
  impact: string;
  validation_evidence_json: string;
  status: string;
  created_utc: string;
};

export async function getApprovals(): Promise<{pending: ApprovalRequest[]; recent: ApprovalRequest[]}> {
  const response = await apiFetch("/api/approvals");
  if (!response.ok) throw await apiError(response, "Approval fetch failed");
  return response.json();
}

export async function decideApproval(
  requestId: string,
  decision: "approved" | "rejected" | "cancelled",
  reason = "",
  idempotencyKey?: string,
) {
  const response = await apiFetch(`/api/approvals/${encodeURIComponent(requestId)}/decide`, {
    method: "POST",
    headers: mutationHeaders(true, idempotencyKey ? { "Idempotency-Key": idempotencyKey } : {}),
    body: JSON.stringify({ decision, reason }),
  });
  if (!response.ok) throw await apiError(response, "Approval decision failed");
  return response.json();
}

export async function getMissionSnapshot(missionId: string): Promise<Record<string, unknown>> {
  const response = await apiFetch(`/api/missions/${encodeURIComponent(missionId)}/snapshot`);
  if (!response.ok) throw await apiError(response, "Mission snapshot failed");
  return response.json();
}

export async function getProviders(): Promise<{providers: Array<Record<string, unknown>>}> {
  const response = await apiFetch("/api/providers");
  if (!response.ok) throw await apiError(response, "Provider status failed");
  return response.json();
}

export async function getMissionArtifacts(missionId: string): Promise<{mission_id: string; artifacts: Record<string,string>; diffs: Array<Record<string,unknown>>}> {
  const response = await apiFetch(`/api/missions/${encodeURIComponent(missionId)}/artifacts`);
  if (!response.ok) throw await apiError(response, "Artifact fetch failed");
  return response.json();
}

export async function getEvaluation(): Promise<{mode:string; provider_spend_inr:number; scorecard:Record<string,Record<string,number>>}> {
  const response = await apiFetch("/api/evaluation");
  if (!response.ok) throw await apiError(response, "Evaluation failed");
  return response.json();
}

export async function compareMissions(left: string, right: string): Promise<Record<string, unknown>> {
  const params = new URLSearchParams({ left, right });
  const response = await apiFetch(`/api/missions/compare?${params.toString()}`);
  if (!response.ok) throw await apiError(response, "Mission comparison failed");
  return response.json();
}

export async function getProjects(): Promise<{projects: Array<{project_id:string;name:string;metadata:Record<string,unknown>;created_utc:string}>}> {
  const response = await apiFetch("/api/projects");
  if (!response.ok) throw await apiError(response, "Project list failed");
  return response.json();
}

export async function saveProject(
  projectId: string,
  name: string,
  repositoryScope: string,
  githubRepository = "",
) {
  const response = await apiFetch("/api/projects", {
    method: "POST",
    headers: mutationHeaders(),
    body: JSON.stringify({
      project_id: projectId,
      name,
      repository_scope: repositoryScope,
      github_repository: githubRepository,
    }),
  });
  if (!response.ok) throw await apiError(response, "Project save failed");
  return response.json();
}

export async function deleteProject(projectId: string) {
  const response = await apiFetch(`/api/projects/${encodeURIComponent(projectId)}`, {
    method: "DELETE",
    headers: mutationHeaders(false),
  });
  if (!response.ok) throw await apiError(response, "Project delete failed");
  return response.json();
}

export async function pingProvider(providerName: string) {
  const response = await apiFetch(`/api/providers/${encodeURIComponent(providerName)}/ping`, {
    method: "POST",
    headers: mutationHeaders(false),
  });
  if (!response.ok) throw await apiError(response, "Provider ping failed");
  return response.json();
}

export async function cancelMission(missionId: string, reason = "cancelled from Next UI") {
  const response = await apiFetch(`/api/missions/${missionId}/cancel`, {
    method: "POST",
    headers: mutationHeaders(),
    body: JSON.stringify({ reason }),
  });
  if (!response.ok) throw await apiError(response, "Mission cancellation failed");
  return response.json();
}
