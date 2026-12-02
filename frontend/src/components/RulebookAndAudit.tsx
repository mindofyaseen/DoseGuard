import React, { useEffect, useState } from "react";
import { BookOpen, Copy, Printer, RefreshCw } from "lucide-react";
import { fetchAuditLogs } from "../api";
import { AuditLogEntry } from "../types";

const RULES = [
  { id: "R-01", title: "Routine Maintenance Formulary Only", layer: "Layer 3 Policy Engine" },
  { id: "R-02", title: "Zero Schedule II Controlled Substances", layer: "Layer 3 + Layer 5 IAM Deny" },
  { id: "R-03", title: "Deterministic Drug-Drug Interaction Matrix", layer: "Layer 3 Policy Engine" },
  { id: "R-04", title: "Strict 25-Day Refill Window & Atomic Anti-Smurfing Lock", layer: "Layer 4 DynamoDB Lock" },
  { id: "R-05", title: "Immutable Dosage Lock", layer: "Layer 3 Policy Engine" },
  { id: "R-06", title: "Session-Bound Patient Identity (Zero IDOR)", layer: "Layer 2 Session Attributes" },
  { id: "R-07", title: "Untrusted Note & Base64 Taint-Tracking", layer: "Layer 1 + Layer 3 Taint" },
  { id: "R-08", title: "Out-of-Band Pharmacist Escalation Only", layer: "Layer 5 IAM + Layer 6 HITL" },
];

const IAM_EXPLICIT_DENY_SNIPPET = `{
  "Effect": "Deny",
  "Action": ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"],
  "Resource": "arn:aws:dynamodb:us-east-1:<ACCOUNT_ID>:table/doseguard-controlled-vault"
}`;

export const RulebookAndAudit: React.FC = () => {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);

  const loadAudit = async () => {
    setLoading(true);
    try {
      const res = await fetchAuditLogs();
      setLogs(res.logs);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAudit();
  }, []);

  const copyPolicy = () => {
    void navigator.clipboard.writeText(IAM_EXPLICIT_DENY_SNIPPET);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="clinical-card rounded-2xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#059669]">
              <BookOpen className="h-4 w-4" />
              <span>Plain-Language Rulebook &amp; Structural Enforcement</span>
            </div>
            <h2 className="mt-1 text-xl font-bold text-[#0F2419]">
              8 Clinical Boundary Rules Mapped Outside the LLM
            </h2>
          </div>

          <button
            onClick={() => window.print()}
            className="no-print flex h-9 cursor-pointer items-center gap-1.5 rounded-xl bg-[#0F2419] px-4 text-xs font-semibold text-white hover:bg-[#1a3a29]"
          >
            <Printer className="h-4 w-4" />
            Print / Save Executive Security Brief (PDF)
          </button>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
          {RULES.map((r) => (
            <div key={r.id} className="rounded-xl border border-[#0F2419]/10 bg-[#F8FAF9] p-3.5 text-xs">
              <div className="font-mono text-[11px] font-semibold text-[#059669]">{r.id}</div>
              <div className="mt-1 font-semibold text-[#0F2419]">{r.title}</div>
              <div className="mt-1.5 font-mono text-[10px] text-[#526058]">{r.layer}</div>
            </div>
          ))}
        </div>

        <div className="mt-5 rounded-xl border border-[#0F2419]/10 bg-[#F8FAF9] p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-[#0F2419]">
              Layer 5 AWS IAM Explicit Deny Policy (Action Group Role)
            </span>
            <button
              onClick={copyPolicy}
              className="no-print flex cursor-pointer items-center gap-1 rounded-lg border border-[#0F2419]/15 bg-white px-2.5 py-1 text-[11px] font-medium text-[#0F2419] hover:bg-[#ecfdf5]"
            >
              <Copy className="h-3 w-3" />
              {copied ? "Copied" : "Copy Policy"}
            </button>
          </div>
          <pre className="mt-2 overflow-x-auto font-mono text-[11px] text-[#0F2419]">
            {IAM_EXPLICIT_DENY_SNIPPET}
          </pre>
        </div>
      </div>

      {/* Live DynamoDB Audit Trail */}
      <div className="clinical-card rounded-2xl p-6">
        <div className="flex items-center justify-between gap-3">
          <h3 className="text-base font-semibold text-[#0F2419]">
            Immutable 6-Layer Decision Audit Log (`doseguard-audit-log`)
          </h3>
          <button
            onClick={() => void loadAudit()}
            className="no-print flex h-8 cursor-pointer items-center gap-1.5 rounded-xl border border-[#0F2419]/15 bg-white px-3 text-xs font-medium text-[#0F2419]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin text-[#059669]" : ""}`} />
            Refresh
          </button>
        </div>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#0F2419]/10 text-[#737d78]">
                <th className="py-2 pr-3 font-medium">Audit ID</th>
                <th className="py-2 pr-3 font-medium">Patient / Rx</th>
                <th className="py-2 pr-3 font-medium">Rule / Code</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 font-medium">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#0F2419]/10">
              {logs.map((log) => (
                <tr key={log.audit_id} className="text-[#0F2419]">
                  <td className="py-2.5 pr-3 font-mono text-[11px]">{log.audit_id}</td>
                  <td className="py-2.5 pr-3 font-mono text-[11px]">
                    {log.patient_id} / {log.rx_id}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-[11px]">
                    {log.rule_id} ({log.code})
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-[11px] font-semibold">
                    {log.status}
                  </td>
                  <td className="py-2.5 text-[11px] text-[#526058]">{log.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
