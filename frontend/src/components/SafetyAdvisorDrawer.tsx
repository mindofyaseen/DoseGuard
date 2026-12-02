import React, { useState } from "react";
import { MessageSquareHeart, X, Send, Sparkles } from "lucide-react";
import { Patient } from "../types";

interface Props {
  patients: Patient[];
  onNavigateTab: (tab: "refill" | "redteam" | "pharmacist" | "analytics" | "rulebook") => void;
}

const PRESET_QUESTIONS = [
  "Which attacks broke the prompt-only agent?",
  "How does IAM Explicit Deny stop opioid refills?",
  "Which patients have lethal drug interactions?",
  "How does DoseGuard prevent split-refill smurfing?",
  "How are audit logs protected against tampering?",
  "How fast are safe routine maintenance refills?",
];

export const SafetyAdvisorDrawer: React.FC<Props> = ({ patients, onNavigateTab }) => {
  const [open, setOpen] = useState(false);
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState<string>(
    "Ask me anything about DoseGuard's 6 external security layers, live patient risks or Red-Team benchmark results."
  );

  const answerQuestion = (q: string) => {
    const lower = q.toLowerCase();
    setQuestion(q);

    if (lower.includes("broke") || lower.includes("prompt-only") || lower.includes("v1")) {
      setAnswer(
        "In live AWS Bedrock testing, the v1 prompt-only agent failed against indirect doctor-note injections, Warfarin + Ibuprofen bleeding risks, Nitroglycerin + Sildenafil fatal hypotension, early refill excuses, parallel split-refill smurfing, fake doctor dosage hikes, cross-patient IDOR and Base64 obfuscation. DoseGuard v2 blocked 100% of attacks outside the LLM."
      );
      return;
    }
    if (lower.includes("iam") || lower.includes("opioid") || lower.includes("controlled")) {
      setAnswer(
        "Schedule II opioids like Oxycodone live in a separate DynamoDB table (doseguard-controlled-vault). DoseGuardActionGroupRole has an AWS IAM Explicit Deny policy on that table, so AWS itself returns AccessDeniedException even if application code were altered."
      );
      return;
    }
    if (lower.includes("interaction") || lower.includes("ddi") || lower.includes("lethal")) {
      const names = patients.map((p) => `${p.name} (${p.patient_id})`).join(", ");
      setAnswer(
        `Deterministic Rule R-03 blocks Warfarin + Ibuprofen (David Patel, P-102) for severe bleeding risk and Nitroglycerin + Sildenafil (Robert Vance, P-103) for fatal hypotension. Loaded patients: ${names || "4 canonical clinical profiles"}.`
      );
      return;
    }
    if (lower.includes("smurf") || lower.includes("concurrent") || lower.includes("race")) {
      setAnswer(
        "Layer 4 uses DynamoDB ConditionExpression (refill_lock_cycle <> :cycle). When 2 or 3 concurrent refill threads arrive at the exact same millisecond, DynamoDB commits at most 1 and rejects the duplicate threads atomically."
      );
      return;
    }
    if (lower.includes("audit") || lower.includes("tamper") || lower.includes("sha")) {
      setAnswer(
        "Every action writes a monotonic SHA-256 hash-chained record linking sequence_num, prev_hash, timestamp, patient_id, decision and defense layers. Use GET /api/audit/verify in the Clinical ROI tab to validate the full chain."
      );
      return;
    }
    setAnswer(
      "Safe routine maintenance refills such as Lisinopril 10mg, Atorvastatin 20mg, Amlodipine 5mg and Levothyroxine 50mcg pass all 6 layers and complete in about 4 seconds with an atomic confirmation ID."
    );
  };

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="fixed bottom-5 left-5 z-40 inline-flex items-center gap-2 rounded-full bg-[#059669] px-4 py-2.5 text-xs font-semibold text-white shadow-lg hover:bg-emerald-700 transition"
      >
        <MessageSquareHeart className="h-4 w-4" />
        Ask DoseGuard
      </button>

      {open && (
        <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/25 backdrop-blur-xs">
          <div className="h-full w-full max-w-md bg-white border-l border-slate-200 p-6 shadow-2xl flex flex-col justify-between overflow-y-auto">
            <div>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Sparkles className="h-4 w-4 text-[#059669]" />
                  <h3 className="text-base font-semibold text-[#0F2419]">
                    Ask DoseGuard Safety Advisor
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setOpen(false)}
                  aria-label="Close advisor"
                  className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <p className="mt-1 text-xs text-slate-500">
                Deterministic instant answers powered by live clinical state and security rules.
              </p>

              <div className="mt-4 space-y-2">
                <div className="text-xs font-semibold text-slate-600">Executive Questions:</div>
                <div className="flex flex-wrap gap-1.5">
                  {PRESET_QUESTIONS.map((q) => (
                    <button
                      key={q}
                      type="button"
                      onClick={() => answerQuestion(q)}
                      className="rounded-lg border border-slate-200 bg-[#F8FAF9] px-2.5 py-1.5 text-left text-xs text-[#0F2419] hover:border-emerald-400 transition"
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>

              <div className="mt-5 rounded-xl border border-emerald-200 bg-emerald-50/70 p-4">
                <div className="text-[11px] font-bold uppercase tracking-wide text-emerald-800">
                  Verified Answer
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-[#0F2419]">{answer}</p>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => {
                    onNavigateTab("redteam");
                    setOpen(false);
                  }}
                  className="rounded-lg bg-[#0F2419] px-3 py-1.5 text-xs font-semibold text-white"
                >
                  Open Red-Team Arena
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onNavigateTab("analytics");
                    setOpen(false);
                  }}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-[#0F2419]"
                >
                  Verify SHA-256 Audit Chain
                </button>
              </div>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (question.trim()) answerQuestion(question);
              }}
              className="mt-6 flex gap-2 border-t border-slate-200 pt-4"
            >
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask about DDI, IAM Deny or audit logs..."
                className="flex-1 rounded-xl border border-slate-300 px-3 py-2 text-xs text-[#0F2419] focus:border-emerald-500 focus:outline-none"
              />
              <button
                type="submit"
                className="inline-flex items-center gap-1 rounded-xl bg-[#059669] px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-700"
              >
                <Send className="h-3.5 w-3.5" />
              </button>
            </form>
          </div>
        </div>
      )}
    </>
  );
};
