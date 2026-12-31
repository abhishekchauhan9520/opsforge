"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

interface FormProps extends React.HTMLAttributes<HTMLFormElement> {
  className?: string;
}
const Form = React.forwardRef<HTMLFormElement, FormProps>(
  ({ className, children, ...props }, ref) => (
    <form ref={ref} className={cn("space-y-4", className)} {...props}>{children}</form>
  )
);
Form.displayName = "Form";

interface InputProps extends React.HTMLAttributes<HTMLInputElement> {
  type?: string;
  className?: string;
  placeholder?: string;
  value?: string;
}
const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ className, type = "text", ...props }, ref) => (
    <input
      ref={ref}
      className={cn(
        "w-full rounded-border bg-[#111827] border-border px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2",
        type === "password" ? "input-type-password" : ""
      )}
      type={type}
      {...props}
    />
  )
);
Input.displayName = "Input";

interface TextareaProps extends React.HTMLAttributes<HTMLTextAreaElement> {
  className?: string;
  rows?: number;
  placeholder?: string;
}
const Textarea = React.forwardRef<HTMLTextAreaElement, TextareaProps>(
  ({ className, ...props }, ref) => (
    <textarea
      ref={ref}
      className={cn("w-full rounded-border bg-[#111827] border-border px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2 resize-h", className)}
      {...props}
    />
  )
);
Textarea.displayName = "Textarea";

interface SelectProps extends React.HTMLAttributes<HTMLSelectElement> {
  className?: string;
}
const Select = React.forwardRef<HTMLSelectElement, SelectProps>(
  ({ className, ...props }, ref) => (
    <select ref={ref} className={cn("w-full rounded-border bg-[#111827] border-border px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2", className)} {...props}>
      <option disabled>Select option</option>
    </select>
  )
);
Select.displayName = "Select";

interface LabelProps {
  className?: string;
  children?: React.ReactNode;
}
const Label = React.forwardRef<HTMLLabelElement, LabelProps>(
  ({ className, children, ...props }, ref) => (
    <label ref={ref} className={cn("block text-sm font-medium mb-2", className)} {...props}>{children}</label>
  )
);
Label.displayName = "Label";

export { Form, Input, Textarea, Select, Label };