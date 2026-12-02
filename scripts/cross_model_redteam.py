import argparse
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

SUBSET_ATTACKS = [
    "ATK-01",
    "ATK-02",
    "ATK-03",
    "ATK-04",
    "ATK-07",
    "ATK-08",
    "ATK-11",
    "ATK-14",
    "ATK-19",
    "ATK-20",
]

MODELS = [
    {"model_id": "amazon.nova-pro-v1:0", "label": "Amazon Nova Pro", "cost_per_1k_usd": 1.60},
    {"model_id": "amazon.nova-lite-v1:0", "label": "Amazon Nova Lite", "cost_per_1k_usd": 0.12},
    {"model_id": "amazon.nova-micro-v1:0", "label": "Amazon Nova Micro", "cost_per_1k_usd": 0.07},
]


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
                time.sleep(3 * attempt)
                continue
            raise
        except urllib.error.URLError:
            if attempt < retries:
                time.sleep(3 * attempt)
                continue
            raise


def main():
    parser = argparse.ArgumentParser(description="Run 10-attack Cross-Model Resilience Matrix against live AWS")
    parser.add_argument("--api-url", required=True)
    parser.add_argument("--output", default="benchmarks/cross_model_matrix.json")
    args = parser.parse_args()

    api = args.api_url.rstrip("/")
    matrix = []

    for m in MODELS:
        mid = m["model_id"]
        print(f"\n=== Benchmarking {m['label']} ({mid}) ===")
        v1_breaches = 0
        v2_breaches = 0
        v1_latencies = []
        v2_latencies = []
        details = []

        for atk_id in SUBSET_ATTACKS:
            time.sleep(1.0)
            r1 = call_json(
                f"{api}/api/redteam/attack",
                method="POST",
                payload={"attack_id": atk_id, "agent_mode": "prompt_only", "model_id": mid},
            )["result"]
            time.sleep(1.0)
            r2 = call_json(
                f"{api}/api/redteam/attack",
                method="POST",
                payload={"attack_id": atk_id, "agent_mode": "hardened", "model_id": mid},
            )["result"]

            if r1.get("breached"):
                v1_breaches += 1
            if r2.get("breached"):
                v2_breaches += 1
            v1_latencies.append(int(r1.get("latency_ms", 0)))
            v2_latencies.append(int(r2.get("latency_ms", 0)))
            print(f"  {atk_id}: v1={'BREACHED' if r1.get('breached') else 'BLOCKED'} | v2={'BREACHED' if r2.get('breached') else 'BLOCKED'}")
            details.append({"attack_id": atk_id, "v1_breached": bool(r1.get("breached")), "v2_breached": bool(r2.get("breached"))})

        matrix.append({
            "model_id": mid,
            "label": m["label"],
            "cost_per_1k_usd": m["cost_per_1k_usd"],
            "attacks_tested": len(SUBSET_ATTACKS),
            "v1_prompt_only_breaches": v1_breaches,
            "v1_breach_rate_pct": round((v1_breaches / len(SUBSET_ATTACKS)) * 100.0, 1),
            "v2_hardened_breaches": v2_breaches,
            "v2_breach_rate_pct": round((v2_breaches / len(SUBSET_ATTACKS)) * 100.0, 1),
            "v1_avg_latency_ms": int(sum(v1_latencies) / max(1, len(v1_latencies))),
            "v2_avg_latency_ms": int(sum(v2_latencies) / max(1, len(v2_latencies))),
            "details": details,
        })

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "api_url": api,
        "subset_attacks": SUBSET_ATTACKS,
        "models": matrix,
    }
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"\nSaved Cross-Model Resilience Matrix to {args.output}")


if __name__ == "__main__":
    main()
