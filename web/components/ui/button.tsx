"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

type Variant = "default" | "destructive" | "secondary" | "outline" | "ghost";
type Size = "default" | "sm" | "lg";

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  className?: string;
  variant?: Variant;
  size?: Size;
  asChild?: boolean;
}

const variants: Record<Variant, string> = {
  default: "bg-emerald-500 text-[#07110a] hover:bg-emerald-400",
  destructive: "bg-rose-500 text-white hover:bg-rose-400",
  secondary: "bg-[#64748b] text-white hover:bg-[#5a6b7d]",
  outline: "border border-emerald-500 text-emerald-400 hover:bg-emerald-400 hover:text-white",
  ghost: "hover:bg-[#1a2331] hover:text-emerald-300",
};

const sizes: Record<Size, string> = {
  default: "h-10 px-4 py-2 text-sm",
  sm: "h-8 px-3 text-xs",
  lg: "h-12 px-6 text-base",
};

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant = "default", size = "default", asChild = false, ...props }, ref) => {
    return (
      <button
        ref={ref}
        className={cn(
          "inline-flex items-center justify-center rounded-md transition-colors focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2",
          variants[variant],
          sizes[size],
          className
        )}
        {...props}
      />
    );
  }
);
Button.displayName = "Button";

export { Button };