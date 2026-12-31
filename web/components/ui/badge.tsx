"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

type Variant = "default" | "secondary" | "destructive" | "emerald" | "outline";

interface BadgeProps extends React.HTMLAttributes<HTMLDivElement> {
  className?: string;
  variant?: Variant;
}

const variants: Record<Variant, string> = {
  default: "bg-[#1a2331] text-[#cbd5e1]",
  secondary: "bg-[#64748b] text-white",
  destructive: "bg-rose-500 text-white",
  emerald: "bg-emerald-500 text-[#07110a]",
  outline: "border border-[#64748b] text-[#64748b] hover:text-white hover:bg-transparent",
};

const Badge = React.forwardRef<HTMLDivElement, BadgeProps>(({ className, variant = "default", ...props }, ref) => (
  <div
    ref={ref}
    className={cn(
      "inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold transition-colors focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2",
      variants[variant],
      className
    )}
    {...props}
  />
));
Badge.displayName = "Badge";

export { Badge };