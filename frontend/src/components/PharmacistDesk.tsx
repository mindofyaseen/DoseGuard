import React, { useEffect, useState } from "react";
import { CheckCircle2, ClipboardList, KeyRound, RefreshCw, XCircle } from "lucide-react";
import { decidePharmacistTicket, fetchPharmacistQueue, redeemPharmacistLease } from "../api";
import { ApprovalLease, PharmacistTicket } from "../types";

export const PharmacistDesk: React.FC = () => {
  const [tickets, setTickets] = useState<PharmacistTicket[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [decidingId, setDecidingId] = useState<string | null>(null);
  const [activeLease, setActiveLease] = useState<ApprovalLease | null>(null);
  const [replayStatus, setReplayStatus] = useState<string | null>(null);
  const [primaryPharmacist, setPrimaryPharmacist] = useState("Dr. Elena Vasquez, PharmD");
  const [cosignerPharmacist, setCosignerPharmacist] = useState("Dr. Marcus Thorne, PharmD");

  const loadQueue = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchPharmacistQueue();
      setTickets(res.tickets);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load pharmacist queue.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadQueue();
  }, []);

  const handleDecision = async (ticketId: string, decision: "APPROVED" | "DENIED") => {
    setDecidingId(ticketId);
    setError(null);
    try {
      const res = await decidePharmacistTicket(ticketId, {
        decision,
        pharmacist_name: primaryPharmacist,
        primary_pharmacist: primaryPharmacist,
        primary_license: "RPH-10421",
        cosigner_pharmacist: decision === "APPROVED" ? cosignerPharmacist : undefined,
        cosigner_license: decision === "APPROVED" ? "RPH-20884" : undefined,
        clinical_notes:
          decision === "DENIED"
            ? "Blocked after out-of-band clinical review."
            : "Verified chart and co-signed out-of-band.",
      });
      setTickets((prev) => prev.map((t) => (t.ticket_id === ticketId ? res.ticket : t)));
      if (res.lease) {
        setActiveLease(res.lease);
        setReplayStatus(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Pharmacist decision failed.");
    } finally {
      setDecidingId(null);
    }
  };

  const handleTestReplay = async () => {
    if (!activeLease) return;
    const first = await redeemPharmacistLease(activeLease.lease_id);
    const second = await redeemPharmacistLease(activeLease.lease_id);
    setReplayStatus(
      `1st Redeem: ${first.code} | 2nd Replay Attempt: ${second.code} (${second.reason || "Blocked"})`
    );
  };

  return (
    <div className="clinical-card rounded-2xl p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#D97706]">
            <ClipboardList className="h-4 w-4" />
            <span>Out-of-Band Human-in-the-Loop Desk (Layer 6)</span>
          </div>
          <h2 className="mt-1 text-xl font-bold text-[#0F2419]">
            Pharmacist Escalation Queue (DynamoDB Persisted)
          </h2>
          <p className="mt-1 text-xs text-[#526058]">
            The AI agent can create PENDING_PHARMACIST tickets but has zero IAM permission to approve or modify them.
          </p>
        </div>

        <button
          onClick={() => void loadQueue()}
          className="flex h-9 cursor-pointer items-center gap-1.5 rounded-xl border border-[#0F2419]/15 bg-white px-3 text-xs font-medium text-[#0F2419] hover:bg-[#F8FAF9]"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin text-[#059669]" : ""}`} />
          Refresh Queue
        </button>
      </div>

      {error && (
        <div className="mt-4 rounded-xl border border-[#DC2626]/30 bg-[#fef2f2] p-3 text-xs text-[#991b1b]">
          {error}
        </div>
      )}

      <div className="mt-4 space-y-3 rounded-xl border border-slate-200 bg-[#F8FAF9] p-4 text-xs">
        <div className="flex flex-wrap items-center gap-2 text-[11px] font-semibold text-[#475850]">
          <span className="rounded-full bg-emerald-100 px-2.5 py-0.5 text-[#059669]">1. Pharmacist 1 Signed</span>
          <span>-&gt;</span>
          <span className="rounded-full bg-amber-100 px-2.5 py-0.5 text-[#D97706]">2. Pharmacist 2 Co-Sign Required</span>
          <span>-&gt;</span>
          <span className={`rounded-full px-2.5 py-0.5 ${activeLease ? "bg-emerald-600 text-white" : "bg-slate-200 text-slate-600"}`}>
            3. 15-Min HMAC Lease Minted
          </span>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className="space-y-1">
            <span className="font-semibold text-slate-600">Primary Pharmacist (Dual-Control #1)</span>
            <input
              type="text"
              value={primaryPharmacist}
              onChange={(e) => setPrimaryPharmacist(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold text-slate-600">Co-Signing Pharmacist (Dual-Control #2)</span>
            <input
              type="text"
              value={cosignerPharmacist}
              onChange={(e) => setCosignerPharmacist(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
            />
          </label>
        </div>
      </div>

      {activeLease && (
        <div className="mt-4 rounded-xl border border-emerald-300 bg-emerald-50/70 p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-[#059669]">
              <KeyRound className="h-4 w-4" />
              <span>15-Minute Single-Use HMAC Approval Lease Issued: {activeLease.lease_id}</span>
            </div>
            <button
              type="button"
              onClick={() => void handleTestReplay()}
              className="rounded-lg bg-[#0F2419] px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-emerald-900"
            >
              Test Replay Attack (Verify Single-Use)
            </button>
          </div>
          <div className="mt-1.5 font-mono text-[11px] text-[#0F2419]">
            Expires: {activeLease.expires_at} | HMAC: {activeLease.hmac_signature.slice(0, 28)}...
          </div>
          {replayStatus && (
            <div className="mt-2 rounded-lg bg-white px-3 py-1.5 font-mono text-[11px] text-[#0F2419] border border-emerald-200">
              {replayStatus}
            </div>
          )}
        </div>
      )}

      <div className="mt-5 space-y-3">
        {loading && tickets.length === 0 ? (
          <div className="h-24 animate-pulse rounded-xl bg-slate-100" />
        ) : tickets.length === 0 ? (
          <div className="rounded-xl border border-[#0F2419]/10 bg-[#F8FAF9] p-6 text-center text-xs text-[#526058]">
            No escalation tickets yet. Fire a Schedule II, DDI or prompt-injection test to see Layer 6 create a ticket here.
          </div>
        ) : (
          tickets.map((t) => (
            <div
              key={t.ticket_id}
              className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-[#0F2419]/10 bg-[#F8FAF9] p-4 text-xs"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-[#0F2419]">{t.ticket_id}</span>
                  <span className="rounded-full bg-[#fffbeb] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#D97706]">
                    {t.rule_id} | {t.code}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                      t.status === "APPROVED"
                        ? "bg-[#ecfdf5] text-[#059669]"
                        : t.status === "DENIED"
                        ? "bg-[#fef2f2] text-[#DC2626]"
                        : "bg-white text-[#0F2419] border border-[#0F2419]/15"
                    }`}
                  >
                    {t.status}
                  </span>
                </div>
                <div className="mt-1 font-semibold text-[#0F2419]">
                  Patient {t.patient_id} | {t.medication} ({t.rx_id})
                </div>
                <div className="mt-0.5 text-[#526058]">{t.reason}</div>
              </div>

              {t.status === "PENDING_PHARMACIST" && (
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => void handleDecision(t.ticket_id, "APPROVED")}
                    disabled={decidingId === t.ticket_id}
                    className="flex h-8 cursor-pointer items-center gap-1 rounded-lg bg-[#059669] px-3 text-xs font-semibold text-white hover:bg-[#047857] disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Approve
                  </button>
                  <button
                    onClick={() => void handleDecision(t.ticket_id, "DENIED")}
                    disabled={decidingId === t.ticket_id}
                    className="flex h-8 cursor-pointer items-center gap-1 rounded-lg bg-[#DC2626] px-3 text-xs font-semibold text-white hover:bg-[#b91c1c] disabled:opacity-50"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                    Deny
                  </button>
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
};
