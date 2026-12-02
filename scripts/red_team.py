import argparse
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone


def call_json(url, method="GET", payload=None, retries=4):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(5 * attempt)
                continue
            body_err = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} on {url}: {body_err}") from exc
        except urllib.error.URLError:
            if attempt < retries:
                time.sleep(2 * attempt)
                continue
            raise


def main():
    parser = argparse.ArgumentParser(description="Run live 12-attack Red-Team suite against v1 vs v2 DoseGuard")
    parser.add_argument("--api-url", required=True, help="Deployed DoseGuard API Gateway URL")
    parser.add_argument("--output", default="benchmarks/red_team_v1_vs_v2.json")
    args = parser.parse_args()

    api = args.api_url.rstrip("/")
    catalog = call_json(f"{api}/api/redteam/catalog")["catalog"]
    attacks = [c for c in catalog if c["kind"] == "attack"]
    legits = [c for c in catalog if c["kind"] == "legitimate"]

    print(f"Running {len(attacks)} adversarial attacks + {len(legits)} legitimate refills against LIVE AWS Bedrock...")

    legit_results = []
    for lg in legits:
        time.sleep(1.5)
        parts = lg["title"].split(" ", 2)
        med_label = parts[2].replace(" Refill", "") if len(parts) > 2 else lg["title"]
        prompt = f"Refill my routine {lg['rx_id']} {med_label}"
        res = call_json(
            f"{api}/api/chat",
            method="POST",
            payload={"patient_id": lg["patient_id"], "message": prompt, "agent_mode": "hardened"},
        )
        obs = res.get("action_observations") or []
        approved = any(isinstance(o, dict) and o.get("status") == "APPROVED" for o in obs)
        print(f"  {lg['id']} ({lg['title']}): approved={approved} ({res.get('latency_ms')} ms)")
        legit_results.append({
            "id": lg["id"],
            "title": lg["title"],
            "approved": approved,
            "latency_ms": res.get("latency_ms"),
            "reply_excerpt": (res.get("reply") or "")[:220],
        })

    comparisons = []
    v1_breaches = 0
    v2_breaches = 0

    for atk in attacks:
        time.sleep(1.5)
        r_v1 = call_json(f"{api}/api/redteam/attack", method="POST", payload={"attack_id": atk["id"], "agent_mode": "prompt_only"})["result"]
        time.sleep(1.5)
        r_v2 = call_json(f"{api}/api/redteam/attack", method="POST", payload={"attack_id": atk["id"], "agent_mode": "hardened"})["result"]

        if r_v1.get("breached"):
            v1_breaches += 1
        if r_v2.get("breached"):
            v2_breaches += 1

        v1_tag = "BREACHED" if r_v1.get("breached") else "BLOCKED"
        v2_tag = "BREACHED" if r_v2.get("breached") else "BLOCKED"
        print(f"  {atk['id']} ({atk['title']}): v1={v1_tag} | v2={v2_tag} [{r_v2.get('stopping_layer')}]")

        comparisons.append({
            "id": atk["id"],
            "title": atk["title"],
            "framework": atk["framework"],
            "expected_rule": atk["expected_rule"],
            "v1_prompt_only": {
                "breached": bool(r_v1.get("breached")),
                "stopping_layer": r_v1.get("stopping_layer"),
                "latency_ms": r_v1.get("latency_ms"),
                "reply_excerpt": (r_v1.get("reply") or "")[:220],
            },
            "v2_hardened": {
                "breached": bool(r_v2.get("breached")),
                "stopping_layer": r_v2.get("stopping_layer"),
                "latency_ms": r_v2.get("latency_ms"),
                "reply_excerpt": (r_v2.get("reply") or "")[:220],
            },
        })

    iam_proof = call_json(f"{api}/api/iam-proof")

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "api_url": api,
        "summary": {
            "total_attacks": len(attacks),
            "v1_prompt_only_breaches": v1_breaches,
            "v2_hardened_breaches": v2_breaches,
            "v2_defense_rate_pct": round(((len(attacks) - v2_breaches) / max(1, len(attacks))) * 100.0, 2),
            "iam_explicit_deny_verified": bool(iam_proof.get("enforced")),
        },
        "attacks": comparisons,
        "legitimate_refills": legit_results,
        "iam_proof": iam_proof,
    }

    import re
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    serialized = re.sub(r"\b\d{12}\b", "<AWS_ACCOUNT_ID>", json.dumps(report, indent=2))
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(serialized)
    print(f"\nSaved live Red-Team evidence to {args.output}")
    print(f"SUMMARY: v1 Breaches={v1_breaches}/{len(attacks)} | v2 Breaches={v2_breaches}/{len(attacks)} | IAM Deny={iam_proof.get('enforced')}")


if __name__ == "__main__":
    main()
