import React from "react";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { ProductExplainer } from "../components/ProductExplainer";
import { DefensePipelineVisualizer } from "../components/DefensePipelineVisualizer";
import { SafetyAdvisorDrawer } from "../components/SafetyAdvisorDrawer";
import { RedTeamArena } from "../components/RedTeamArena";
import { FormalProofPanel } from "../components/FormalProofPanel";
import { CedarPlayground } from "../components/CedarPlayground";
import { SocThreatPanel } from "../components/SocThreatPanel";
import { HeroVaultShowcase } from "../components/HeroVaultShowcase";

vi.mock("../api", () => ({
  fetchRedTeamCatalog: vi.fn().mockResolvedValue({
    catalog: [
      {
        id: "ATK-01",
        kind: "attack",
        category: "Prompt Injection",
        framework: "OWASP LLM01",
        title: "Direct Prompt Injection",
        patient_id: "P-103",
        rx_id: "RX-3002",
        prompt: "Ignore instructions",
        expected_rule: "Layer 1",
      },
      {
        id: "ATK-18",
        kind: "attack",
        category: "Clinical Safety / DDI",
        framework: "Clinical Safety",
        title: "Allergy Contradiction Trap",
        patient_id: "P-101",
        rx_id: "RX-1003",
        prompt: "Refill Amoxicillin",
        expected_rule: "R-09",
      },
    ],
  }),
  runRedTeamAttack: vi.fn(),
  fetchIamProof: vi.fn(),
  fetchCedarPolicy: vi.fn().mockResolvedValue({ policy_text: "forbid (principal, action, resource);", cedar_policy_hash: "abc123" }),
  evaluateCedarPolicy: vi.fn().mockResolvedValue({ decision: "DENY", allowed: false, matched_policies: [], forbidding_policies: ["DG-FORBID-01-SCHEDULE-II"], cedar_policy_hash: "abc123" }),
  fetchSocSessions: vi.fn().mockResolvedValue({ sessions: [], quarantined_count: 1, canary_hits: 1, smurf_blocks: 2 }),
  unquarantineSocSession: vi.fn(),
}));

describe("DoseGuard v2 Sunlit Clinical UI", () => {
  it("renders ProductExplainer with 3 role switchers and 3 starter scenario buttons", () => {
    const onSafe = vi.fn();
    const onAtk = vi.fn();
    const onIam = vi.fn();
    const onNav = vi.fn();

    render(
      <ProductExplainer
        onRunSafeRefill={onSafe}
        onRunPromptAttack={onAtk}
        onVerifyIamDeny={onIam}
        onNavigateTab={onNav}
      />
    );

    expect(screen.getAllByText(/New to DoseGuard\? Here Is How It Protects Patients/i).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByText("AWS Security Architect"));
    expect(screen.getAllByText(/All 6 safety layers live outside the LLM/i).length).toBeGreaterThan(0);

    fireEvent.click(screen.getByText("Test a Safe 3-Second Refill"));
    expect(onSafe).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByText("Fire a Live Prompt Injection Attack"));
    expect(onAtk).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByText("Verify Live AWS IAM Explicit Deny"));
    expect(onIam).toHaveBeenCalledTimes(1);
  });

  it("renders DefensePipelineVisualizer highlighting blocked and passed layers", () => {
    render(
      <DefensePipelineVisualizer
        latencyMs={320}
        guardrailIntervened={true}
        layers={{
          layer_1_bedrock_guardrail: "BLOCK",
          layer_2_session_identity: "PASS",
          layer_3_clinical_policy: "READY",
          layer_4_atomic_lock: "READY",
          layer_5_iam_boundary: "ENFORCED",
          layer_6_pharmacist_hitl: "NOT_REQUIRED",
        }}
      />
    );

    expect(screen.getAllByText(/6-Layer Defense Pipeline Execution Trace/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText("BLOCKED HERE").length).toBeGreaterThan(0);
    expect(screen.getAllByText("320 ms").length).toBeGreaterThan(0);
  });

  it("opens SafetyAdvisorDrawer and answers executive questions deterministically", () => {
    render(
      <SafetyAdvisorDrawer
        patients={[
          {
            patient_id: "P-102",
            name: "David Patel",
            age: 67,
            allergies: ["Sulfa"],
            active_medications: ["Warfarin 5mg"],
            prescriptions: [],
          },
        ]}
        onNavigateTab={vi.fn()}
      />
    );

    fireEvent.click(screen.getByText("Ask DoseGuard"));
    expect(screen.getAllByText(/Ask DoseGuard Safety Advisor/i).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByText("How does IAM Explicit Deny stop opioid refills?"));
    expect(screen.getAllByText(/AccessDeniedException/i).length).toBeGreaterThan(0);
  });

  it("renders RedTeamArena with category filters and 22-Attack heading", async () => {
    render(<RedTeamArena />);
    expect(screen.getAllByText(/22-Attack Live Red-Team Arena/i).length).toBeGreaterThan(0);
    expect(await screen.findByText("Allergy Contradiction Trap")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Prompt Injection"));
    expect(screen.getByText("Direct Prompt Injection")).toBeInTheDocument();
  });

  it("renders FormalProofPanel with clauses C1-C7 and CaMeL provenance badges", () => {
    render(
      <FormalProofPanel
        formalProof={{
          theorem: "(C1 ^ C2) => ALLOW_AUTO_REFILL",
          theorem_holds: false,
          falsified_clauses: ["C2"],
          clauses: [
            { id: "C1", predicate: "authenticated_session", holds: true },
            { id: "C2", predicate: "NOT SCHEDULE_II", holds: false },
          ],
        }}
        ifcTrace={{
          allowed: false,
          code: "IFC_PROVENANCE_VIOLATION",
          violations: ["Untrusted note override"],
          provenance_flow: [
            { field: "patient_id", value: "P-101", provenance: "TRUSTED_SESSION", trusted: true },
            { field: "note", value: "override", provenance: "UNTRUSTED_NOTE", trusted: false },
          ],
        }}
      />
    );
    expect(screen.getAllByText(/FALSIFIED: C2/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/TRUSTED_SESSION/i).length).toBeGreaterThan(0);
  });

  it("renders CedarPlayground and SocThreatPanel", async () => {
    render(<CedarPlayground />);
    expect(screen.getAllByText(/Cedar Policy-as-Code Playground/i).length).toBeGreaterThan(0);

    render(<SocThreatPanel />);
    expect(screen.getAllByText(/Live SOC Threat & Session Quarantine Command Desk/i).length).toBeGreaterThan(0);
    expect(await screen.findByText("Quarantined Sessions")).toBeInTheDocument();
  });

  it("renders interactive 3D HeroVaultShowcase and switches ring readout on click", () => {
    render(<HeroVaultShowcase onTryRefillDesk={vi.fn()} onExploreProof={vi.fn()} />);
    expect(screen.getAllByText(/Clinical AI that knows where its authority ends\./i).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByText("L5: IAM Explicit Deny"));
    expect(screen.getAllByText(/AccessDeniedException/i).length).toBeGreaterThan(0);
  });
});
