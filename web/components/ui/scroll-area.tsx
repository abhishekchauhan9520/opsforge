"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

type ScrollAreaProps = React.HTMLAttributes<HTMLDivElement>;
const ScrollArea = React.forwardRef<HTMLDivElement, ScrollAreaProps>(({ className, children, ...props }, ref) => (
  <div ref={ref} className={cn("relative overflow-hidden", className)} {...props}>
    {children}
  </div>
));
ScrollArea.displayName = "ScrollArea";

type ScrollAreaScrollbarProps = React.HTMLAttributes<HTMLDivElement> & { orientation?: "vertical" | "horizontal" };
const ScrollAreaScrollbar = React.forwardRef<HTMLDivElement, ScrollAreaScrollbarProps>(({ className, orientation = "vertical", ...props }, ref) => (
  <div ref={ref} className={cn("flex touch-none select-none transition-colors", orientation === "vertical" ? "w-2" : "h-2", className)} {...props} />
));
ScrollAreaScrollbar.displayName = "ScrollAreaScrollbar";

type ScrollAreaThumbProps = React.HTMLAttributes<HTMLDivElement> & { orientation?: "vertical" | "horizontal" };
const ScrollAreaThumb = React.forwardRef<HTMLDivElement, ScrollAreaThumbProps>(({ className, orientation = "vertical", ...props }, ref) => (
  <div ref={ref} className={cn("relative rounded-full bg-border w-full", orientation === "vertical" ? "w-full" : "h-full", className)} {...props} />
));
ScrollAreaThumb.displayName = "ScrollAreaThumb";

export { ScrollArea, ScrollAreaScrollbar, ScrollAreaThumb };
