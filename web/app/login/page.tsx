"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { bootstrap, getAuthStatus, login, type AuthStatus } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [checking, setChecking] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const [orgName, setOrgName] = useState("");
  const [orgSlug, setOrgSlug] = useState("");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");

  useEffect(() => {
    let cancelled = false;
    getAuthStatus()
      .then((next) => {
        if (cancelled) return;
        if (next.authenticated) {
          router.replace("/");
          return;
        }
        setStatus(next);
      })
      .catch(() => {
        if (!cancelled) setError("The OpsForge API is unavailable. Check that the backend is running.");
      })
      .finally(() => {
        if (!cancelled) setChecking(false);
      });
    return () => {
      cancelled = true;
    };
  }, [router]);

  const bootstrapRequired = status?.bootstrap_required === true;
  const sessionMode = status?.auth_mode === "session";

  const submit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError("");
    if (bootstrapRequired) {
      if (password !== confirm) {
        setError("Passwords do not match.");
        return;
      }
      if (password.length < 12) {
        setError("Use a password with at least 12 characters.");
        return;
      }
    }
    setBusy(true);
    try {
      if (bootstrapRequired) {
        await bootstrap(orgName, orgSlug, email, password, displayName);
      } else {
        await login(orgSlug, email, password);
      }
      router.replace("/");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  };

  if (checking) {
    return (
      <main className="auth-shell" aria-busy="true">
        <section className="auth-card">
          <span className="eyebrow">OPSFORGE</span>
          <h1>Checking authentication…</h1>
        </section>
      </main>
    );
  }

  if (status && !sessionMode) {
    return (
      <main className="auth-shell">
        <section className="auth-card">
          <span className="eyebrow">OPSFORGE</span>
          <h1>Single sign-on required</h1>
          <p className="auth-hint">
            This deployment uses {status.auth_mode === "oidc" ? "OIDC bearer authentication" : "local development authentication"}.
            Sign in through your configured identity provider or start the local development session.
          </p>
          {error && <div className="auth-error" role="alert">{error}</div>}
        </section>
      </main>
    );
  }

  return (
    <main className="auth-shell">
      <section className="auth-card">
        <div className="auth-brand"><span className="mark">OF</span><div><span className="eyebrow">OPSFORGE CONTROL PLANE</span><b>Secure operations console</b></div></div>
        <h1>{bootstrapRequired ? "Set up your organization" : "Sign in to OpsForge"}</h1>
        <p className="auth-hint">
          {bootstrapRequired
            ? "Create the first organization and owner account. This first-run setup is disabled automatically once an organization exists."
            : "Use your organization slug, email, and password. Sessions are HttpOnly, server-issued, and role-checked on every request."}
        </p>
        <form className="auth-form" onSubmit={(event) => void submit(event)}>
          {bootstrapRequired && (
            <>
              <label className="auth-field">Organization name
                <input required autoComplete="organization" value={orgName} onChange={(event) => setOrgName(event.target.value)} placeholder="Acme Engineering" />
              </label>
              <label className="auth-field">Organization slug
                <input required autoComplete="off" value={orgSlug} onChange={(event) => setOrgSlug(event.target.value.toLowerCase())} pattern="[a-z0-9][a-z0-9-]{1,47}" placeholder="acme" />
              </label>
            </>
          )}
          {!bootstrapRequired && (
            <label className="auth-field">Organization slug
              <input required autoComplete="organization" value={orgSlug} onChange={(event) => setOrgSlug(event.target.value.toLowerCase())} placeholder="acme" />
            </label>
          )}
          <label className="auth-field">Email
            <input required type="email" autoComplete="username" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="you@company.com" />
          </label>
          {bootstrapRequired && (
            <label className="auth-field">Display name
              <input autoComplete="name" value={displayName} onChange={(event) => setDisplayName(event.target.value)} placeholder="Optional" />
            </label>
          )}
          <label className="auth-field">Password
            <input required type="password" autoComplete={bootstrapRequired ? "new-password" : "current-password"} value={password} onChange={(event) => setPassword(event.target.value)} />
          </label>
          {bootstrapRequired && (
            <label className="auth-field">Confirm password
              <input required type="password" autoComplete="new-password" value={confirm} onChange={(event) => setConfirm(event.target.value)} />
            </label>
          )}
          {error && <div className="auth-error" role="alert">{error}</div>}
          <button className="launch" disabled={busy} type="submit">
            {busy ? "Please wait…" : bootstrapRequired ? "Create organization" : "Sign in"}
          </button>
        </form>
        <p className="auth-footnote">
          Roles are assigned by organization membership. Browser-local role switches and role headers are no longer accepted.
        </p>
      </section>
    </main>
  );
}
