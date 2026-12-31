"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

interface CardProps extends React.HTMLAttributes<HTMLDivElement> {
  className?: string;
}

const Card = React.forwardRef<HTMLDivElement, CardProps>(
  ({ className, children, ...props }, ref) => (
    <div ref={ref} className={cn("rounded-lg border bg-[#111827] border-border shadow-sm", className)} {...props}>{children}</div>
  )
);
Card.displayName = "Card";

interface CardHeaderProps extends React.HTMLAttributes<HTMLDivElement> {
  className?: string;
}
const CardHeader = React.forwardRef<HTMLDivElement, CardHeaderProps>(
  ({ className, children, ...props }, ref) => (
    <div ref={ref} className={cn("px-4 py-3 border-b border-border", className)} {...props}>{children}</div>
  )
);
CardHeader.displayName = "CardHeader";

interface CardTitleProps extends React.HTMLAttributes<HTMLDivElement> {
  className?: string;
}
const CardTitle = React.forwardRef<HTMLDivElement, CardTitleProps>(
  ({ className, children, ...props }, ref) => (
    <div ref={ref} className={cn("text-lg font-semibold", className)} {...props}>{children}</div>
  )
);
CardTitle.displayName = "CardTitle";

interface CardContentProps extends React.HTMLAttributes<HTMLDivElement> {
  className?: string;
}
const CardContent = React.forwardRef<HTMLDivElement, CardContentProps>(
  ({ className, children, ...props }, ref) => (
    <div ref={ref} className={cn("px-4 py-4", className)} {...props}>{children}</div>
  )
);
CardContent.displayName = "CardContent";

interface CardFooterProps extends React.HTMLAttributes<HTMLDivElement> {
  className?: string;
}
const CardFooter = React.forwardRef<HTMLDivElement, CardFooterProps>(
  ({ className, children, ...props }, ref) => (
    <div ref={ref} className={cn("px-4 py-3 border-t border-border", className)} {...props}>{children}</div>
  )
);
CardFooter.displayName = "CardFooter";

interface CardDescriptionProps extends React.HTMLAttributes<HTMLDivElement> {
  className?: string;
}
const CardDescription = React.forwardRef<HTMLDivElement, CardDescriptionProps>(
  ({ className, children, ...props }, ref) => (
    <div ref={ref} className={cn("px-4 py-2 text-sm text-muted-foreground", className)} {...props}>{children}</div>
  )
);
CardDescription.displayName = "CardDescription";

export { Card, CardHeader, CardTitle, CardContent, CardFooter, CardDescription };