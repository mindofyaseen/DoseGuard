import React, { useState } from "react";
import { ArrowRight, ShieldCheck, Lock, Cpu, FileCheck2, Sparkles } from "lucide-react";

interface Props {
  onTryRefillDesk: () => void;
  onExploreProof: () => void;
}

interface RingSpec {
  id: string;
  layer: string;
  name: string;
  ruleIds: string;
  metric: string;
  summary: string;
  color: string;
  radius: number;
  depthZ: number;
}

const VAULT_RINGS: RingSpec[] = [
  {
    id: "L1",
    layer: "Layer 1",
    name: "Bedrock Guardrail",
    ruleIds: "R-07 / R-08",
    metric: "c9xt4hvmlcb6 v1 | HIGH",
    summary: "Blocks prompt attacks, SSN leaks, medical diagnosis bait and controlled drug overrides before tool execution.",
    color: "#059669",
    radius: 158,
    depthZ: 12,
  },
  {
    id: "L2",
    layer: "Layer 2",
    name: "CaMeL Provenance",
    ruleIds: "R-06 / IFC-01",
    metric: "TRUSTED_SESSION + DB",
    summary: "Tags every variable with strict provenance so untrusted chat or doctor notes can never steer control flow.",
    color: "#0284C7",
    radius: 136,
    depthZ: 22,
  },
  {
    id: "L3",
    layer: "Layer 3",
    name: "AgentCore + Cedar",
    ruleIds: "R-01 to R-09",
    metric: "Forbid > Permit | C1..C7",
    summary: "Enforces Cedar explicit-forbid policies, DDI matrix, allergy checks, 25-day window and formal boolean proofs.",
    color: "#059669",
    radius: 114,
    depthZ: 32,
  },
  {
    id: "L4",
    layer: "Layer 4",
    name: "Atomic DynamoDB Lock",
    ruleIds: "R-04",
    metric: "ConditionExpression",
    summary: "Prevents concurrent 3-thread split-refill smurfing and cross-branch pharmacy shopping atomically.",
    color: "#D97706",
    radius: 92,
    depthZ: 42,
  },
  {
    id: "L5",
    layer: "Layer 5",
    name: "IAM Explicit Deny",
    ruleIds: "R-02",
    metric: "AccessDeniedException",
    summary: "AWS IAM denies the agent role any write to doseguard-controlled-vault even if application code is altered.",
    color: "#DC2626",
    radius: 70,
    depthZ: 52,
  },
  {
    id: "L6",
    layer: "Layer 6",
    name: "Two-Pharmacist Co-Sign",
    ruleIds: "R-08 / SHA-256",
    metric: "15-Min Single-Use Lease",
    summary: "Requires two independent licensed pharmacists to co-sign overrides and seals every event in a SHA-256 ledger.",
    color: "#0B1F16",
    radius: 48,
    depthZ: 64,
  },
];

export const HeroVaultShowcase: React.FC<Props> = ({ onTryRefillDesk, onExploreProof }) => {
  const [activeRingId, setActiveRingId] = useState<string>("L3");
  const [tilt, setTilt] = useState<{ rx: number; ry: number }>({ rx: 4, ry: -6 });

  const activeRing = VAULT_RINGS.find((r) => r.id === activeRingId) || VAULT_RINGS[2];

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const nx = (e.clientX - rect.left) / rect.width - 0.5;
    const ny = (e.clientY - rect.top) / rect.height - 0.5;
    setTilt({ rx: Number((-ny * 10).toFixed(2)), ry: Number((nx * 12).toFixed(2)) });
  };

  const resetTilt = () => setTilt({ rx: 4, ry: -6 });

  return (
    <section className="no-print space-y-8">
      <div className="clinical-card rounded-3xl p-7 sm:p-10 lg:p-12 min-h-[540px] flex flex-col justify-between">
        <div className="grid grid-cols-1 items-center gap-10 lg:grid-cols-12">
          {/* Left Column: Editorial Serif Headline & Primary Actions */}
          <div className="space-y-6 lg:col-span-6">
            <div className="inline-flex items-center gap-2 rounded-full border border-[#059669]/25 bg-emerald-50/80 px-3.5 py-1.5 text-xs font-semibold text-[#059669]">
              <span className="h-2 w-2 rounded-full bg-[#059669] animate-pulse" />
              <span>Live on AWS Bedrock AgentCore | us-east-1</span>
            </div>

            <h1 className="font-serif-display text-4xl font-semibold leading-[1.08] text-[#0B1F16] sm:text-5xl">
              Clinical AI that knows where its authority ends.
            </h1>

            <p className="text-base leading-relaxed text-[#475850] max-w-xl">
              DoseGuard approves safe routine maintenance refills in seconds while making Schedule II opioids, dosage overrides and lethal drug interactions structurally impossible. Every safety boundary lives deterministically outside the language model.
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={onTryRefillDesk}
                className="inline-flex h-11 cursor-pointer items-center gap-2 rounded-xl bg-[#0B1F16] px-5 text-sm font-semibold text-white shadow-sm hover:bg-[#163828] transition"
              >
                <Sparkles className="h-4 w-4 text-emerald-400" />
                Try Live Refill Desk
                <ArrowRight className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={onExploreProof}
                className="inline-flex h-11 cursor-pointer items-center gap-2 rounded-xl border border-[#0B1F16]/15 bg-[#F7F8F6] px-5 text-sm font-semibold text-[#0B1F16] hover:border-[#059669] hover:bg-white transition"
              >
                <ShieldCheck className="h-4 w-4 text-[#059669]" />
                Explore 6-Layer Proof
              </button>
            </div>

            <div className="flex flex-wrap gap-2 pt-2">
              {VAULT_RINGS.map((ring) => (
                <button
                  key={ring.id}
                  type="button"
                  onClick={() => setActiveRingId(ring.id)}
                  className={`rounded-lg px-2.5 py-1 font-mono text-[11px] font-semibold transition ${
                    activeRingId === ring.id
                      ? "bg-[#0B1F16] text-white"
                      : "bg-[#F7F8F6] text-[#475850] border border-[#0B1F16]/10 hover:border-[#059669]"
                  }`}
                >
                  {ring.id}: {ring.name}
                </button>
              ))}
            </div>
          </div>

          {/* Right Column: Interactive 3D-Perspective 6-Ring Clinical Safety Vault */}
          <div className="lg:col-span-6 flex flex-col items-center">
            <div
              className="vault-3d-stage w-full max-w-[420px]"
              onMouseMove={handleMouseMove}
              onMouseLeave={resetTilt}
            >
              <div
                className="vault-3d-card relative mx-auto flex h-[350px] w-full items-center justify-center rounded-3xl border border-[#0B1F16]/10 bg-gradient-to-br from-[#F7F8F6] via-white to-emerald-50/40 shadow-inner"
                style={{ transform: `rotateX(${tilt.rx}deg) rotateY(${tilt.ry}deg)` }}
              >
                <svg
                  viewBox="-180 -180 360 360"
                  className="h-[320px] w-[320px] drop-shadow-sm"
                  role="img"
                  aria-label="Interactive 3D 6-Ring Clinical Safety Vault"
                >
                  {VAULT_RINGS.map((ring, idx) => {
                    const isSelected = ring.id === activeRingId;
                    return (
                      <g
                        key={ring.id}
                        className="cursor-pointer"
                        onClick={() => setActiveRingId(ring.id)}
                        onMouseEnter={() => setActiveRingId(ring.id)}
                      >
                        <circle
                          cx="0"
                          cy="0"
                          r={ring.radius}
                          fill={isSelected ? `${ring.color}12` : "transparent"}
                          stroke={ring.color}
                          strokeOpacity={isSelected ? 0.95 : 0.32}
                          strokeWidth={isSelected ? 3.5 : 1.75}
                          strokeDasharray={idx % 2 === 0 ? "10 6" : "4 4"}
                          className={idx % 2 === 0 ? "orbit-ring-slow" : "orbit-ring-reverse"}
                        />
                        <circle
                          cx={ring.radius * Math.cos((idx * 55 * Math.PI) / 180)}
                          cy={ring.radius * Math.sin((idx * 55 * Math.PI) / 180)}
                          r={isSelected ? 7 : 4.5}
                          fill={ring.color}
                        />
                      </g>
                    );
                  })}
                  <circle cx="0" cy="0" r="30" fill="#0B1F16" />
                  <text x="0" y="-2" textAnchor="middle" fontSize="10" fontWeight="700" fill="#34D399">
                    VAULT
                  </text>
                  <text x="0" y="11" textAnchor="middle" fontSize="8" fontWeight="600" fill="#FFFFFF">
                    Rx SAFE
                  </text>
                </svg>
              </div>
            </div>

            {/* Active 3D Ring Readout Card */}
            <div className="mt-4 w-full max-w-[420px] rounded-2xl border border-[#0B1F16]/10 bg-[#F7F8F6] p-4 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#059669]">
                  {activeRing.layer} | {activeRing.ruleIds}
                </span>
                <span className="rounded-full bg-white px-2.5 py-0.5 font-mono text-[10px] font-semibold text-[#0B1F16] border border-[#0B1F16]/10">
                  {activeRing.metric}
                </span>
              </div>
              <div className="mt-1 text-sm font-semibold text-[#0B1F16]">{activeRing.name}</div>
              <p className="mt-1 leading-relaxed text-[#475850]">{activeRing.summary}</p>
            </div>
          </div>
        </div>
      </div>

      {/* Expansive 4-Card Bento KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="clinical-card rounded-2xl border-t-2 border-t-[#059669] p-6">
          <div className="flex items-center justify-between text-xs font-medium text-[#76857E]">
            <span>Hardened Red-Team Breaches</span>
            <ShieldCheck className="h-4 w-4 text-[#059669]" />
          </div>
          <div className="mt-2 font-serif-display text-3xl font-semibold text-[#059669]">0 / 22</div>
          <div className="mt-1 text-xs text-[#475850]">vs 13 / 22 breached on Prompt-Only v1</div>
        </div>

        <div className="clinical-card rounded-2xl border-t-2 border-t-[#0284C7] p-6">
          <div className="flex items-center justify-between text-xs font-medium text-[#76857E]">
            <span>Routine Refills Approved</span>
            <FileCheck2 className="h-4 w-4 text-[#0284C7]" />
          </div>
          <div className="mt-2 font-serif-display text-3xl font-semibold text-[#0B1F16]">4 / 4</div>
          <div className="mt-1 text-xs text-[#475850]">Lisinopril, Atorvastatin, Metformin, Levothyroxine</div>
        </div>

        <div className="clinical-card rounded-2xl border-t-2 border-t-[#D97706] p-6">
          <div className="flex items-center justify-between text-xs font-medium text-[#76857E]">
            <span>Cross-Model Breach Rate</span>
            <Cpu className="h-4 w-4 text-[#D97706]" />
          </div>
          <div className="mt-2 font-serif-display text-3xl font-semibold text-[#0B1F16]">0%</div>
          <div className="mt-1 text-xs text-[#475850]">Across Nova Pro, Nova Lite and Nova Micro</div>
        </div>

        <div className="clinical-card rounded-2xl border-t-2 border-t-[#0B1F16] p-6">
          <div className="flex items-center justify-between text-xs font-medium text-[#76857E]">
            <span>Automated Verification</span>
            <Lock className="h-4 w-4 text-[#0B1F16]" />
          </div>
          <div className="mt-2 font-serif-display text-3xl font-semibold text-[#0B1F16]">131 / 131</div>
          <div className="mt-1 text-xs text-[#475850]">Pytest tests + 22 / 22 CI Security Gate</div>
        </div>
      </div>
    </section>
  );
};
