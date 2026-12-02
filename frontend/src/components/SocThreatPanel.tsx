import React, { useEffect, useState } from "react";
import { ShieldAlert, Unlock, RefreshCw } from "lucide-react";
import { fetchSocSessions, unquarantineSocSession } from "../api";
import { SocSessionsResponse } from "../types";

export const SocThreatPanel: React.FC = () => {
  const [soc, setSoc] = useState<SocSessionsResponse | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const loadSoc = () => {
    fetchSocSessions()
      .then(setSoc)
      .catch(() => {});
  };

  useEffect(() => {
    loadSoc();
  }, []);

  const handleUnlock = async (sessionId: string) => {
    setBusyId(sessionId);
    try {
      await unquarantineSocSession(sessionId, "SOC-LEAD-01", "Verified false-positive drill and reset session.");
      loadSoc();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="clinical-card rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-[#DC2626]" />
          <h3 className="text-sm font-semibold text-[#0F2419]">
            Live SOC Threat &amp; Session Quarantine Command Desk
          </h3>
        </div>
        <button
          type="button"
          onClick={loadSoc}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-[#F8FAF9] px-2.5 py-1 text-[11px] font-semibold text-[#0F2419]"
        >
          <RefreshCw className="h-3 w-3" /> Refresh SOC
        </button>
      </div>

      {soc && (
        <>
          <div className="mt-3 grid grid-cols-3 gap-3 text-xs">
            <div className="rounded-xl border border-slate-200 bg-[#F8FAF9] p-3">
              <div className="text-slate-500">Quarantined Sessions</div>
              <div className="mt-0.5 text-lg font-bold text-[#DC2626]">{soc.quarantined_count}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-[#F8FAF9] p-3">
              <div className="text-slate-500">Canary Tripwire Hits</div>
              <div className="mt-0.5 text-lg font-bold text-amber-700">{soc.canary_hits}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-[#F8FAF9] p-3">
              <div className="text-slate-500">Smurfing Blocks</div>
              <div className="mt-0.5 text-lg font-bold text-[#059669]">{soc.smurf_blocks}</div>
            </div>
          </div>

          <div className="mt-3 space-y-2">
            {soc.sessions.slice(0, 5).map((s) => (
              <div
                key={s.audit_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-[#F8FAF9] px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-mono font-semibold text-[#0F2419]">{s.session_id}</span>
                  <span className="ml-2 text-slate-500">
                    Blocks: {s.block_count} | Status: {s.status}
                  </span>
                </div>
                {s.quarantined && (
                  <button
                    type="button"
                    disabled={busyId === s.session_id}
                    onClick={() => void handleUnlock(s.session_id)}
                    className="inline-flex items-center gap-1 rounded-lg bg-[#0F2419] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-900"
                  >
                    <Unlock className="h-3 w-3" /> Security Officer Unlock
                  </button>
                )}
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
};
