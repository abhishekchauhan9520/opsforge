"use client";

import { Toaster, toast, useSonner } from "sonner";

export function ToasterClient() {
  return <Toaster position="bottom-right" richColors closeButton duration={4000} />;
}

export type AppToast = {
  id: string;
  title?: string;
  description?: string;
  variant?: "default" | "destructive";
};

export function useToast() {
  const sonner = useSonner();
  return {
    toast: ({ title, description, variant }: AppToast) => {
      if (variant === "destructive") {
        return toast.error(title, { description });
      }
      return toast.success(title, { description });
    },
  };
}
