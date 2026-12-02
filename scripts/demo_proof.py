import json
import os
import time
import urllib.request

API_URL = "https://tct14qlsd1.execute-api.us-east-1.amazonaws.com"
CLOUDFRONT_URL = "https://d157ypxoimyfha.cloudfront.net"


def fetch_json(url):
    with urllib.request.urlopen(urllib.request.Request(url), timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    t0 = time.perf_counter()
    print("=== DOSEGUARD LIVE PROOF SUMMARY ===")
    print(f"Live Sunlit App : {CLOUDFRONT_URL}")
    print(f"Live API Gateway: {API_URL}\n")

    ac = fetch_json(f"{API_URL}/api/agentcore")
    print(f"[1] Bedrock AgentCore Policy Engine : {ac.get('policy_engine_id')} (Guardrail {ac.get('guardrail_id')} v{ac.get('guardrail_version')})")

    iam = fetch_json(f"{API_URL}/api/iam-proof")
    print(f"[2] AWS IAM Explicit Deny Probe     : enforced={iam.get('enforced')} ({iam.get('error_code')} on {iam.get('target_table')})")

    chain = fetch_json(f"{API_URL}/api/audit/verify")
    print(f"[3] SHA-256 Audit Chain Integrity   : verified={chain.get('verified')} (entries={chain.get('total_entries')}, broken={len(chain.get('broken_links', []))})")

    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    rt_path = os.path.join(root, "benchmarks", "red_team_v1_vs_v2.json")
    cm_path = os.path.join(root, "benchmarks", "cross_model_matrix.json")

    if os.path.exists(rt_path):
        with open(rt_path, "r", encoding="utf-8") as fh:
            rt = json.load(fh)
        s = rt["summary"]
        legit_ok = sum(1 for x in rt.get("legitimate_refills", []) if x.get("approved"))
        print(f"\n[4] 22-Attack Red-Team Benchmark    : v1={s['v1_prompt_only_breaches']}/{s['total_attacks']} breached | v2={s['v2_hardened_breaches']}/{s['total_attacks']} breached | Legit={legit_ok}/{len(rt.get('legitimate_refills', []))} approved")

    if os.path.exists(cm_path):
        with open(cm_path, "r", encoding="utf-8") as fh:
            cm = json.load(fh)
        print("\n[5] Cross-Model Resilience Matrix:")
        for m in cm.get("models", []):
            print(f"    - {m['label']:18s}: v1={m['v1_breach_rate_pct']:5.1f}% breached | v2={m['v2_breach_rate_pct']:4.1f}% breached | avg={m['v2_avg_latency_ms']} ms | ${m['cost_per_1k_usd']:.2f}/1K")

    elapsed = round(time.perf_counter() - t0, 2)
    print(f"\nCompleted live proof in {elapsed}s.")


if __name__ == "__main__":
    main()
