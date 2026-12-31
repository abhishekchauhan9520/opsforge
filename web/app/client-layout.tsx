"use client";

import { useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { authFetch } from "@/lib/api";

import AuthGate from "./auth-gate";
import Shell from "@/components/shell";
import { ToasterClient } from "@/components/toaster";

export default function ClientLayout({
  children,
}: {
  children: React.ReactNode;
  params?: Promise<{}>;
}) {
  const [principal, setPrincipal] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    authFetch("/api/auth/status")
      .then(async (r) => {
        if (cancelled) return;
        const data = await r.json();
        setPrincipal(data.principal ?? null);
        setLoading(false);
      })
      .catch(() => {
        setPrincipal(null);
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) return null;

  return (
    <AuthGate>
      <Shell>{children}</Shell>
      <ToasterClient />
    </AuthGate>
  );
}