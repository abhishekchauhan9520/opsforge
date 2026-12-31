"use client";

import { useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { authFetch, logout, type Principal } from "@/lib/api";
import { cn } from "@/lib/utils";

export default function Shell({ children }: { children: React.ReactNode }) {
  // During SSR, render children without client-only hooks.
  if (typeof window === "undefined") return <>{children}</>;

  const pathname = usePathname();
  const router = useRouter();

  const [principal, setPrincipal] = useState<Principal | null>(null);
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

  // Navigation using router - called after hooks above for consistent order
  useEffect(() => {
    // Hash change navigation handled by AuthGate/routing
    return () => {};
  }, []);

  return (
    <nav className="fixed left-0 top-0 bottom-0 w-64 bg-[#0d1016] border-right border-border z-40 flex flex-col">
      <div className="p-4 border-b border-border">
        <span className="text-xs font-medium text-muted-foreground uppercase tracking-wider">OpsForge</span>
      </div>
      <ul className="flex-1 flex flex-col space-y-1 px-2 pb-4">
        <li>
          <a
            href="/"
            className={cn(
              "flex items-center rounded-md px-3 py-2 text-sm font-medium text-[#cbd5e1] hover:text-emerald-400 hover:bg-[#1a2331]",
              "bg-[#1a2331]"
            )}
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              className="w-4 h-4 shrink-0"
              viewBox="0 0 24 24"
              fill="currentColor"
            >
              <path d="M3 12l2-2m6 8l2-2m-7-8l2-2m6 8l2-2m-7-8l2-2" />
            </svg>
            Dashboard
          </a>
        </li>
        <li>
          <a
            href="/missions"
            className={cn(
              "flex items-center rounded-md px-3 py-2 text-sm font-medium text-[#cbd5e1] hover:text-emerald-400 hover:bg-[#1a2331]",
              "bg-[#1a2331]"
            )}
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              className="w-4 h-4 shrink-0"
              viewBox="0 0 24 24"
              fill="currentColor"
            >
              <path d="M12 6v6l4 2" />
            </svg>
            Missions
          </a>
        </li>
        <li>
          <a
            href="/findings"
            className={cn(
              "flex items-center rounded-md px-3 py-2 text-sm font-medium text-[#cbd5e1] hover:text-emerald-400 hover:bg-[#1a2331]",
              "bg-[#1a2331]"
            )}
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              className="w-4 h-4 shrink-0"
              viewBox="0 0 24 24"
              fill="currentColor"
            >
              <path d="M12 22s8-4 8-10V5l-5-5-5 5v8c0 6 8 10 8 10z" />
            </svg>
            Findings
          </a>
        </li>
      </ul>
    </nav>
  );
}