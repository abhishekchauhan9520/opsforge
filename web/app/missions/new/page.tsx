"use client";

import { useState } from "react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ChevronRight, Play, FileText, Cloud, Zap, ShieldCheck } from "lucide-react";
import { submitMission, type MissionPayload } from "@/lib/api";

const STEPS = [
  { key: "source", label: "Source", icon: <FileText className="w-4 h-4" /> },
  { key: "objective", label: "Objective", icon: <Cloud className="w-4 h-4" /> },
  { key: "policy", label: "Execution policy", icon: <ShieldCheck className="w-4 h-4" /> },
  { key: "review", label: "Review & launch", icon: <Play className="w-4 h-4" /> },
] as const;

type FormData = {
  sourceType: "preset" | "public" | "private" | "paste" | "upload";
  presetId?: string;
  repoUrl?: string;
  pastedContent?: string;
  uploadedFile?: File;
  objectiveType: "audit" | "remediate" | "design" | "debug" | "incident" | "runbook";
  cloudTarget: string;
  compliance?: string;
  agentRoute: "supervisor" | "direct";
  modelPolicy: string;
  budgetInr: string;
  workerStepCap: string;
  remediationRounds: string;
  approvalRequired: boolean;
  language: string;
  outputFormat: string;
};

export default function SetupWizardPage() {
  const [stepIndex, setStepIndex] = useState(0);
  const [form, setForm] = useState<FormData>({
    sourceType: "preset",
    objectiveType: "audit",
    cloudTarget: "AWS",
    agentRoute: "supervisor",
    modelPolicy: "standard",
    budgetInr: "5.00",
    workerStepCap: "10",
    remediationRounds: "3",
    approvalRequired: true,
    language: "English",
    outputFormat: "JSON",
  });

  const steps = [
    { key: "source", label: "Source", Component: "preset" },
    { key: "objective", label: "Objective", Component: "objective" },
    { key: "policy", label: "Execution policy", Component: "policy" },
    { key: "review", label: "Review & launch", Component: "review" },
  ];

  function setFormSourceType(value: FormData["sourceType"]) {
    setForm({ ...form, sourceType: value });
  }

  function setFormObjectiveType(value: FormData["objectiveType"]) {
    setForm({ ...form, objectiveType: value });
  }

  function setFormAgentRoute(value: FormData["agentRoute"]) {
    setForm({ ...form, agentRoute: value });
  }

  function setFormModelPolicy(value: string) {
    setForm({ ...form, modelPolicy: value });
  }

  function setFormBudgetInr(value: string) {
    setForm({ ...form, budgetInr: value });
  }

  function setFormWorkerStepCap(value: string) {
    setForm({ ...form, workerStepCap: value });
  }

  function setFormRemediationRounds(value: string) {
    setForm({ ...form, remediationRounds: value });
  }

  function setFormApprovalRequired(value: boolean) {
    setForm({ ...form, approvalRequired: value });
  }

  function setFormLanguage(value: string) {
    setForm({ ...form, language: value });
  }

  function setFormOutputFormat(value: string) {
    setForm({ ...form, outputFormat: value });
  }

  function setFormCloudTarget(value: string) {
    setForm({ ...form, cloudTarget: value });
  }

  function setFormCompliance(value: string | undefined) {
    setForm({ ...form, compliance: value });
  }

  function setFormPresetId(value: string | undefined) {
    setForm({ ...form, presetId: value });
  }

  function setFormRepoUrl(value: string | undefined) {
    setForm({ ...form, repoUrl: value });
  }

  function setFormPastedContent(value: string | undefined) {
    setForm({ ...form, pastedContent: value });
  }

  function setFormUploadedFile(value: File | undefined) {
    setForm({ ...form, uploadedFile: value });
  }

  function handleSourceTypeChange(item: { id: string }) {
    const value = item.id as FormData["sourceType"];
    setFormSourceType(value);
  }

  function handleObjectiveTypeChange(type: "audit" | "remediate" | "design" | "debug" | "incident" | "runbook") {
    setFormObjectiveType(type);
  }

  function handleCloudTargetChange(e: React.ChangeEvent<HTMLSelectElement>) {
    setFormCloudTarget(e.target.value);
  }

  function handleComplianceChange(e: React.ChangeEvent<HTMLInputElement>) {
    setFormCompliance(e.target.value);
  }

  function handleAgentRouteChange(e: React.ChangeEvent<HTMLSelectElement>) {
    setFormAgentRoute(e.target.value as FormData["agentRoute"]);
  }

  function handleModelPolicyChange(e: React.ChangeEvent<HTMLSelectElement>) {
    setFormModelPolicy(e.target.value);
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {[
          { id: "preset", label: "Preset mission", desc: "Use a saved mission template." },
          { id: "public", label: "Public repository", desc: "Scan a public GitHub repository." },
          { id: "private", label: "Private repository", desc: "Connect a private repository." },
          { id: "paste", label: "Paste content", desc: "Paste logs, configuration, or notes." },
          { id: "upload", label: "File upload", desc: "Upload logs or configuration files." },
        ].map((item) => {
          const isActive = form.sourceType === item.id;
          return (
            <button
              key={item.id}
              onClick={() => handleSourceTypeChange(item)}
              className={cn(
                "flex flex-col items-start gap-2 p-4 rounded-medium border transition-colors",
                isActive ? "border-emerald-500 bg-emerald-500/10" : "border-[#202733] bg-[#0d1016] hover:bg-[#151a22]"
              )}
            >
              <div className={`h-8 w-8 rounded flex items-center justify-center ${isActive ? "bg-emerald-500 text-[#07110a]" : "bg-[#151a22] text-[#8d98a8]"}`}>
                <Zap className="w-4 h-4" />
              </div>
              <div>
                <div className="text-sm font-medium">{item.label}</div>
                <div className="text-xs text-[#8d98a8]">{item.desc}</div>
              </div>
            </button>
          );
        })}
      </div>

      {form.sourceType === "private" && (
        <div className="space-y-2">
          <label className="text-xs font-medium text-muted-foreground">Repository URL</label>
          <input
            value={form.repoUrl ?? ""}
            onChange={(e) => setFormRepoUrl(e.target.value)}
            placeholder="https://github.com/owner/repo"
            className="w-full rounded-medium border border-[#202733] bg-[#0b0e13] px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-emerald-500"
          />
        </div>
      )}
      {form.sourceType === "paste" && (
        <div className="space-y-2">
          <label className="text-xs font-medium text-muted-foreground">Paste logs, configuration, architecture notes, or incident files</label>
          <textarea
            value={form.pastedContent ?? ""}
            onChange={(e) => setFormPastedContent(e.target.value)}
            rows={8}
            placeholder="Paste content here…"
            className="w-full rounded-medium border border-[#202733] bg-[#0b0e13] px-3 py-2 text-sm font-mono focus:outline-none focus:ring-1 focus:ring-emerald-500"
          />
        </div>
      )}
    </div>
  );
}