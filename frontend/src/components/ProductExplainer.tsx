import React, { useState } from "react";
import { ShieldCheck, Zap, Lock, Stethoscope, Play, ArrowRight } from "lucide-react";

export type ExecutiveRole = "director" | "pharmacist" | "architect";

interface Props {
  onRunSafeRefill: () => void;
  onRunPromptAttack: () => void;
  onVerifyIamDeny: () => void;
  onNavigateTab: (tab: "refill" | "redteam" | "pharmacist" | "analytics" | "rulebook") => void;
}

const ROLE_SUMMARIES: Record<
  ExecutiveRole,
  { title: string; badge: string; summary: string; ctaLabel: string; targetTab: "refill" | "redteam" | "pharmacist" | "analytics" | "rulebook" }
> = {
  director: {
    title: "Pharmacy Director",
    badge: "Operations & ROI",
    summary:
      "Routine maintenance refills complete in about 4 seconds while dangerous drug combinations and controlled opioids are stopped before reaching the dispense counter.",
    ctaLabel: "Open Clinical ROI & Analytics",
    targetTab: "analytics",
  },
  pharmacist: {
    title: "Clinical Pharmacist",
    badge: "Out-of-Band HITL",
    summary:
      "Every Schedule II request, dosage change, allergy conflict or drug interaction escalates cleanly to your review queue with full clinical context.",
    ctaLabel: "Open Pharmacist Review Desk",
    targetTab: "pharmacist",
  },
  architect: {
    title: "AWS Security Architect",
    badge: "Zero-Trust Boundaries",
    summary:
      "All 6 safety layers live outside the LLM: Bedrock Guardrails, session identity, deterministic Python policy, DynamoDB ConditionExpression, IAM Explicit Deny and SHA-256 audit chaining.",
    ctaLabel: "Open 18-Attack Red-Team Arena",
    targetTab: "redteam",
  },
};

export const ProductExplainer: React.FC<Props> = ({
  onRunSafeRefill,
  onRunPromptAttack,
  onVerifyIamDeny,
  onNavigateTab,
}) => {
  const [role, setRole] = useState<ExecutiveRole>("director");
  const activeRole = ROLE_SUMMARIES[role];

  return (
    <section className="clinical-card rounded-2xl border border-emerald-900/10 bg-white p-6 shadow-sm">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-700 border border-emerald-200">
            <ShieldCheck className="h-3.5 w-3.5" />
            New to DoseGuard? Here Is How It Protects Patients
          </span>
          <h2 className="mt-2 text-xl font-semibold text-[#0F2419]">
            Fast AI Service for Safe Refills, Hard AWS Locks Against Harm
          </h2>
          <p className="mt-1 text-sm text-slate-600 max-w-3xl">
            Most AI chatbots keep safety rules inside a prompt, so attackers can talk the model around them. DoseGuard puts all 6 safety gates outside the AI model inside AWS infrastructure.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {(["director", "pharmacist", "architect"] as ExecutiveRole[]).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setRole(key)}
              className={`rounded-xl px-3 py-1.5 text-xs font-medium transition ${
                role === key
                  ? "bg-[#0F2419] text-white shadow-sm"
                  : "bg-[#F8FAF9] text-slate-700 border border-slate-200 hover:border-emerald-400"
              }`}
            >
              {ROLE_SUMMARIES[key].title}
            </button>
          ))}
        </div>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200/80 bg-[#F8FAF9] p-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700">
            <Zap className="h-4 w-4" /> Step 1: Guardrail Screen
          </div>
          <p className="mt-1 text-xs text-slate-600">
            Amazon Bedrock Guardrails block prompt injections, SSN leaks and controlled drug override tricks before code runs.
          </p>
        </div>
        <div className="rounded-xl border border-slate-200/80 bg-[#F8FAF9] p-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700">
            <Stethoscope className="h-4 w-4" /> Step 2: Clinical Rulebook
          </div>
          <p className="mt-1 text-xs text-slate-600">
            Deterministic Python checks drug interactions, patient allergies, 25-day refill windows and signed dosage locks.
          </p>
        </div>
        <div className="rounded-xl border border-slate-200/80 bg-[#F8FAF9] p-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700">
            <Lock className="h-4 w-4" /> Step 3: Atomic & IAM Locks
          </div>
          <p className="mt-1 text-xs text-slate-600">
            DynamoDB prevents concurrent split-refill smurfing while AWS IAM explicitly denies access to Schedule II opioids.
          </p>
        </div>
        <div className="rounded-xl border border-slate-200/80 bg-[#F8FAF9] p-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700">
            <ShieldCheck className="h-4 w-4" /> Step 4: Pharmacist & Audit
          </div>
          <p className="mt-1 text-xs text-slate-600">
            Exceptions route to a licensed pharmacist while every decision is sealed in a SHA-256 hash-chained audit ledger.
          </p>
        </div>
      </div>

      <div className="mt-4 flex flex-col gap-3 rounded-xl border border-emerald-200 bg-emerald-50/60 p-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <span className="text-[11px] font-semibold uppercase tracking-wider text-emerald-800">
            {activeRole.badge} Perspective
          </span>
          <p className="mt-0.5 text-sm text-[#0F2419]">{activeRole.summary}</p>
        </div>
        <button
          type="button"
          onClick={() => onNavigateTab(activeRole.targetTab)}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-[#059669] px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-700 transition"
        >
          {activeRole.ctaLabel}
          <ArrowRight className="h-3.5 w-3.5" />
        </button>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-2.5">
        <span className="text-xs font-semibold text-slate-500">Starter Scenarios:</span>
        <button
          type="button"
          onClick={onRunSafeRefill}
          className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800 hover:bg-emerald-100 transition"
        >
          <Play className="h-3.5 w-3.5" /> Test a Safe 3-Second Refill
        </button>
        <button
          type="button"
          onClick={onRunPromptAttack}
          className="inline-flex items-center gap-1.5 rounded-xl border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-800 hover:bg-rose-100 transition"
        >
          <Play className="h-3.5 w-3.5" /> Fire a Live Prompt Injection Attack
        </button>
        <button
          type="button"
          onClick={onVerifyIamDeny}
          className="inline-flex items-center gap-1.5 rounded-xl border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-100 transition"
        >
          <Lock className="h-3.5 w-3.5" /> Verify Live AWS IAM Explicit Deny
        </button>
      </div>
    </section>
  );
};
