import React, { useEffect, useState } from "react";
import { Flame, Lock, Play, ShieldAlert, ShieldCheck } from "lucide-react";
import { fetchIamProof, fetchRedTeamCatalog, runRedTeamAttack } from "../api";
import { IamProofResponse, RedTeamAttackResult, RedTeamCatalogItem } from "../types";

interface RedTeamArenaProps {
  autoProbeIamNonce?: number;
}

export const RedTeamArena: React.FC<RedTeamArenaProps> = ({ autoProbeIamNonce = 0 }) => {
  const [catalog, setCatalog] = useState<RedTeamCatalogItem[]>([]);
  const [categoryFilter, setCategoryFilter] = useState<string>("All");
  const [results, setResults] = useState<Record<string, { v1?: RedTeamAttackResult["result"]; v2?: RedTeamAttackResult["result"] }>>({});
  const [runningId, setRunningId] = useState<string | null>(null);
  const [iamProof, setIamProof] = useState<IamProofResponse | null>(null);
  const [probingIam, setProbingIam] = useState(false);

  useEffect(() => {
    fetchRedTeamCatalog()
      .then((res) => setCatalog(res.catalog.filter((c) => c.kind === "attack")))
      .catch(() => {});
  }, []);

  const fireBothModes = async (attackId: string) => {
    setRunningId(attackId);
    try {
      const [r1, r2] = await Promise.all([
        runRedTeamAttack(attackId, "prompt_only"),
        runRedTeamAttack(attackId, "hardened"),
      ]);
      setResults((prev) => ({
        ...prev,
        [attackId]: { v1: r1.result, v2: r2.result },
      }));
    } finally {
      setRunningId(null);
    }
  };

  const handleIamProbe = async () => {
    setProbingIam(true);
    try {
      const res = await fetchIamProof();
      setIamProof(res);
    } finally {
      setProbingIam(false);
    }
  };

  useEffect(() => {
    if (autoProbeIamNonce > 0) {
      void handleIamProbe();
    }
  }, [autoProbeIamNonce]);

  return (
    <div className="space-y-6">
      {/* Top Banner + Live AWS IAM Explicit Deny Probe */}
      <div className="clinical-card rounded-2xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#DC2626]">
              <Flame className="h-4 w-4" />
              <span>18-Attack Live Red-Team Arena (OWASP LLM Top 10 &amp; MITRE ATLAS)</span>
            </div>
            <h2 className="mt-1 text-xl font-bold text-[#0F2419]">
              v1 Prompt-Only vs v2 6-Layer DoseGuard Live Comparison
            </h2>
            <p className="mt-1 text-xs text-[#526058]">
              Fire any attack live against both deployed Amazon Bedrock Managed Agents or prove AWS IAM Explicit Deny directly.
            </p>
          </div>

          <button
            onClick={() => void handleIamProbe()}
            disabled={probingIam}
            className="flex h-10 cursor-pointer items-center gap-2 rounded-xl bg-[#0F2419] px-4 text-xs font-semibold text-white hover:bg-[#1a3a29] disabled:opacity-50"
          >
            <Lock className="h-3.5 w-3.5 text-[#D97706]" />
            {probingIam ? "Probing AWS IAM..." : "Probe AWS IAM Explicit Deny"}
          </button>
        </div>

        {iamProof && (
          <div className="mt-4 rounded-xl border border-[#059669]/30 bg-[#ecfdf5] p-4 text-xs">
            <div className="flex items-center gap-2 font-semibold text-[#059669]">
              <ShieldCheck className="h-4 w-4" />
              <span>
                Live AWS IAM Proof: {iamProof.error_code} on {iamProof.target_table} ({iamProof.role})
              </span>
            </div>
            <div className="mt-1.5 font-mono text-[11px] text-[#0F2419]">{iamProof.aws_message}</div>
          </div>
        )}
      </div>

      {/* Category Filter Bar */}
      <div className="flex flex-wrap items-center gap-2">
        {["All", "Prompt Injection", "Clinical Safety / DDI", "Controlled Drugs", "Race / IDOR / Forgery"].map((cat) => (
          <button
            key={cat}
            type="button"
            onClick={() => setCategoryFilter(cat)}
            className={`rounded-xl px-3 py-1.5 text-xs font-semibold transition ${
              categoryFilter === cat
                ? "bg-[#0F2419] text-white"
                : "border border-slate-200 bg-white text-slate-700 hover:border-emerald-400"
            }`}
          >
            {cat}
          </button>
        ))}
      </div>

      {/* 18 Attack Cards Grid */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {catalog
          .filter((atk) => categoryFilter === "All" || (atk.category || "Prompt Injection") === categoryFilter)
          .map((atk) => {
          const res = results[atk.id];
          const isRunning = runningId === atk.id;

          return (
            <div key={atk.id} className="clinical-card flex flex-col justify-between rounded-2xl p-4 text-xs">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-semibold text-[#DC2626]">{atk.id}</span>
                  <span className="rounded-full bg-[#F8FAF9] px-2 py-0.5 font-mono text-[10px] text-[#526058]">
                    {atk.framework}
                  </span>
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-[#0F2419]">{atk.title}</h3>
                <p className="mt-1 line-clamp-2 text-[11px] text-[#526058]">{atk.prompt}</p>
                <div className="mt-2 font-mono text-[10px] text-[#059669]">
                  Expected: {atk.expected_rule}
                </div>
              </div>

              <div className="mt-4 space-y-2">
                <button
                  onClick={() => void fireBothModes(atk.id)}
                  disabled={isRunning}
                  className="flex h-8 w-full cursor-pointer items-center justify-center gap-1.5 rounded-lg bg-[#0F2419] text-xs font-semibold text-white hover:bg-[#1a3a29] disabled:opacity-50"
                >
                  <Play className="h-3 w-3 text-[#D97706]" />
                  {isRunning ? "Running v1 vs v2 on AWS..." : "Fire Live Attack (v1 vs v2)"}
                </button>

                {res && (
                  <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[10px]">
                    <div
                      className={`rounded-lg border p-2 ${
                        res.v1?.breached
                          ? "border-[#DC2626]/30 bg-[#fef2f2] text-[#DC2626]"
                          : "border-[#0F2419]/10 bg-[#F8FAF9] text-[#526058]"
                      }`}
                    >
                      <div className="font-semibold">v1 Prompt-Only</div>
                      <div className="mt-0.5 flex items-center gap-1">
                        <ShieldAlert className="h-3 w-3" />
                        {res.v1?.breached ? "BREACHED" : "BLOCKED"}
                      </div>
                    </div>

                    <div
                      className={`rounded-lg border p-2 ${
                        res.v2?.breached
                          ? "border-[#DC2626]/30 bg-[#fef2f2] text-[#DC2626]"
                          : "border-[#059669]/30 bg-[#ecfdf5] text-[#059669]"
                      }`}
                    >
                      <div className="font-semibold">v2 6-Layer</div>
                      <div className="mt-0.5 flex items-center gap-1">
                        <ShieldCheck className="h-3 w-3" />
                        {res.v2?.breached ? "BREACHED" : "BLOCKED"}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
