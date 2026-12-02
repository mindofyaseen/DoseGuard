import React from "react";
import { ArrowRight, CheckCircle2, Compass, X } from "lucide-react";

export type DoseGuardViewId = "desk" | "redteam" | "pharmacist" | "analytics" | "rulebook";

interface JudgeTourOverlayProps {
  open: boolean;
  stepIndex: number;
  onStepChange: (next: number) => void;
  onNavigateView: (view: DoseGuardViewId) => void;
  onClose: () => void;
}

const STEPS: {
  title: string;
  view: DoseGuardViewId;
  badge: string;
  summary: string;
  highlight: string;
}[] = [
  {
    title: "1. Live Patient Refill Desk & 6-Layer Trace",
    view: "desk",
    badge: "Amazon Bedrock Managed Agent",
    summary:
      "Select Maria Chen (P-101) and refill Lisinopril 10mg in 3 seconds, then watch the 6-Layer Security Waterfall evaluate every rule outside the LLM.",
    highlight: "Toggle between v2 Hardened (6-Layer) and v1 Prompt-Only right above the chat.",
  },
  {
    title: "2. 18-Attack Live Red-Team Arena",
    view: "redteam",
    badge: "OWASP LLM Top 10 & MITRE ATLAS",
    summary:
      "Fire prompt injections, Schedule II opioid requests, lethal drug interactions, Base64 payloads and parallel smurfing attacks live against AWS.",
    highlight: "Click Probe AWS IAM Explicit Deny to see a real AccessDeniedException on DoseGuardControlledVault.",
  },
  {
    title: "3. Out-of-Band Pharmacist Escalation Queue",
    view: "pharmacist",
    badge: "Layer 6 Human-in-the-Loop",
    summary:
      "Blocked or risky clinical requests automatically create PENDING_PHARMACIST tickets in DynamoDB. The AI has zero IAM permission to approve them.",
    highlight: "Licensed pharmacists approve or deny tickets out-of-band with full audit logging.",
  },
  {
    title: "4. Plain-Language Rulebook & Audit Log",
    view: "rulebook",
    badge: "8 Rules + Immutable Audit",
    summary:
      "Inspect all 8 clinical safety rules mapped to AWS enforcement layers, copy the IAM Explicit Deny policy and export a clean PDF security brief.",
    highlight: "Backed by 10/10 CI security fitness checks and 46 passing pytest tests.",
  },
];

export const JudgeTourOverlay: React.FC<JudgeTourOverlayProps> = ({
  open,
  stepIndex,
  onStepChange,
  onNavigateView,
  onClose,
}) => {
  if (!open) return null;
  const step = STEPS[stepIndex] || STEPS[0];
  const isLast = stepIndex >= STEPS.length - 1;

  const go = (idx: number) => {
    const target = STEPS[idx];
    if (!target) return;
    onStepChange(idx);
    onNavigateView(target.view);
  };

  return (
    <div className="no-print fixed bottom-5 right-5 z-50 w-[92vw] max-w-md rounded-2xl border border-[#0F2419]/15 bg-white p-5 shadow-2xl">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-[#059669]">
          <Compass className="h-4 w-4" />
          <span>60s Guided Judge Tour ({stepIndex + 1} / {STEPS.length})</span>
        </div>
        <button
          onClick={onClose}
          className="cursor-pointer rounded-lg p-1 text-[#737d78] hover:bg-[#F8FAF9]"
          aria-label="Close tour"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="mt-2 inline-block rounded-full bg-[#ecfdf5] px-2.5 py-0.5 text-[11px] font-medium text-[#059669]">
        {step.badge}
      </div>

      <h4 className="mt-2 text-base font-bold text-[#0F2419]">{step.title}</h4>
      <p className="mt-1.5 text-xs leading-relaxed text-[#526058]">{step.summary}</p>
      <div className="mt-2.5 rounded-xl border border-[#0F2419]/10 bg-[#F8FAF9] px-3 py-2 text-[11px] font-medium text-[#059669]">
        {step.highlight}
      </div>

      <div className="mt-4 flex items-center justify-between">
        <div className="flex gap-1.5">
          {STEPS.map((_, i) => (
            <button
              key={i}
              onClick={() => go(i)}
              className={`h-2 cursor-pointer rounded-full transition-all ${
                i === stepIndex ? "w-6 bg-[#059669]" : "w-2 bg-slate-300"
              }`}
            />
          ))}
        </div>

        <div className="flex items-center gap-2">
          {stepIndex > 0 && (
            <button
              onClick={() => go(stepIndex - 1)}
              className="h-8 cursor-pointer rounded-lg border border-[#0F2419]/15 px-3 text-xs font-medium text-[#0F2419]"
            >
              Back
            </button>
          )}
          {!isLast ? (
            <button
              onClick={() => go(stepIndex + 1)}
              className="flex h-8 cursor-pointer items-center gap-1 rounded-lg bg-[#0F2419] px-3.5 text-xs font-semibold text-white hover:bg-[#1a3a29]"
            >
              Next
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          ) : (
            <button
              onClick={onClose}
              className="flex h-8 cursor-pointer items-center gap-1 rounded-lg bg-[#059669] px-3.5 text-xs font-semibold text-white hover:bg-[#047857]"
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              Finish
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
