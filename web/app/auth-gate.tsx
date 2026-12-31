"use client";

import { useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { authFetch } from "@/lib/api";

function ProtectedShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [state, setState] = useState<"loading" | "ready" | "error">("loading");
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    authFetch("/api/auth/status")
      .then(async (r) => {
        if (cancelled) return;
        const data = await r.json();
        if (!data.authenticated) {
          router.replace("/login");
          return;
        }
        setState("ready");
      })
      .catch(() => {
        if (cancelled) return;
        setError("The OpsForge API is unavailable. Check that the backend is running.");
        setState("error");
      });
    return () => {
      cancelled = true;
    };
  }, [router]);

  useEffect(() => {
    const onUnauthorized = () => router.replace("/login");
    window.addEventListener("opsforge:unauthorized", onUnauthorized);
    return () => window.removeEventListener("opsforge:unauthorized", onUnauthorized);
  }, [router]);

  if (state === "error") {
    return (
      <main className="auth-shell">
        <section className="auth-card" role="alert">
          <span className="eyebrow">CONNECTION ERROR</span>
          <h1>Control plane offline</h1>
          <p>{error}</p>
          <button className="launch" onClick={() => window.location.reload()}>Retry</button>
        </section>
      </main>
    );
  }

  if (state === "loading") {
    return (
      <main className="auth-shell" aria-busy="true">
        <section className="auth-card">
          <span className="eyebrow">OPSFORGE</span>
          <h1>Verifying session…</h1>
        </section>
      </main>
    );
  }

  return <>{children}</>;
}

export default function AuthGate({ children }: { children: React.ReactNode }) {
  if (typeof window === "undefined") return <>{children}</>;

  const pathname = usePathname();
  if (pathname === "/login") return <>{children}</>;
  return <ProtectedShell>{children}</ProtectedShell>;
}