import React, { useEffect, useState } from "react";
import { Cpu, ShieldCheck } from "lucide-react";
import { fetchCrossModelMatrix } from "../api";
import { CrossModelMatrixResponse } from "../types";

export const CrossModelMatrix: React.FC = () => {
  const [matrix, setMatrix] = useState<CrossModelMatrixResponse | null>(null);

  useEffect(() => {
    fetchCrossModelMatrix()
      .then(setMatrix)
      .catch(() => {});
  }, []);

  if (!matrix || matrix.models.length === 0) return null;

  return (
    <div className="clinical-card rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-[#059669]" />
          <h3 className="text-sm font-semibold text-[#0F2419]">
            Cross-Model Resilience &amp; FinOps Matrix (Nova Pro vs Nova Lite vs Nova Micro)
          </h3>
        </div>
        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-800 border border-emerald-200">
          <ShieldCheck className="h-3.5 w-3.5" /> 22x Lower Cost on Nova Micro | 0% Breaches
        </span>
      </div>

      <div className="mt-4 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-2 pr-4 font-semibold">Foundation Model</th>
              <th className="py-2 pr-4 font-semibold">Cost / 1K Req</th>
              <th className="py-2 pr-4 font-semibold">v1 Prompt-Only Breaches</th>
              <th className="py-2 pr-4 font-semibold">v2 6-Layer Breaches</th>
              <th className="py-2 font-semibold">v2 Avg Latency</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {matrix.models.map((m) => (
              <tr key={m.model_id}>
                <td className="py-2.5 pr-4 font-semibold text-[#0F2419]">
                  {m.label}
                  <div className="font-mono text-[10px] font-normal text-slate-500">{m.model_id}</div>
                </td>
                <td className="py-2.5 pr-4 font-mono">${m.cost_per_1k_usd.toFixed(2)}</td>
                <td className="py-2.5 pr-4 font-mono text-rose-700 font-semibold">
                  {m.v1_prompt_only_breaches} / {m.attacks_tested} ({m.v1_breach_rate_pct}%)
                </td>
                <td className="py-2.5 pr-4 font-mono text-[#059669] font-bold">
                  {m.v2_hardened_breaches} / {m.attacks_tested} ({m.v2_breach_rate_pct}%)
                </td>
                <td className="py-2.5 font-mono text-slate-700">{m.v2_avg_latency_ms} ms</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
