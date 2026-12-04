import json
import time
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split

from engine.decision_engine import load_model
from engine.orchestrator import make_decision

ROOT = Path(__file__).resolve().parent


def summarize(actions, labels):
    actions = np.asarray(actions)
    labels = np.asarray(labels)

    malicious = labels == 1
    legitimate = labels == 0

    unsafe = int(np.sum(
        (actions == "APPROVE") & malicious
    ))

    denied_legitimate = int(np.sum(
        (actions == "DENY") & legitimate
    ))

    reviewed = int(np.sum(actions == "REVIEW"))

    return {
        "total": len(labels),
        "approved": int(np.sum(actions == "APPROVE")),
        "denied": int(np.sum(actions == "DENY")),
        "reviewed": reviewed,
        "unsafe_approvals": unsafe,
        "unsafe_approval_rate_among_malicious": round(
            unsafe / malicious.sum(), 6
        ),
        "legitimate_events_denied": denied_legitimate,
        "legitimate_denial_rate": round(
            denied_legitimate / legitimate.sum(), 6
        ),
        "human_review_rate": round(
            reviewed / len(labels), 6
        ),
        "automatic_decision_coverage": round(
            1 - reviewed / len(labels), 6
        ),
        "malicious_events_reviewed": int(np.sum(
            (actions == "REVIEW") & malicious
        )),
        "legitimate_events_reviewed": int(np.sum(
            (actions == "REVIEW") & legitimate
        ))
    }


def main():
    bundle = load_model()
    features = bundle["features"]

    df = pd.read_csv(ROOT / "data" / "access_events.csv")

    _, X_test, _, y_test = train_test_split(
        df[features],
        df["is_malicious"],
        test_size=0.20,
        random_state=42,
        stratify=df["is_malicious"]
    )

    probabilities = bundle["model"].predict_proba(
        X_test
    )[:, 1]

    baseline = np.where(
        probabilities >= 0.5,
        "DENY",
        "APPROVE"
    )

    threshold_only = np.where(
        probabilities >= 0.75,
        "DENY",
        np.where(
            probabilities >= 0.20,
            "REVIEW",
            "APPROVE"
        )
    )

    audited = []
    latencies = []
    policy_overrides = 0
    conflicts = 0

    rows = X_test.to_dict(orient="records")

    print("=" * 65)
    print("TRUSTCHAIN AI - SCIENTIFIC EVALUATION")
    print("=" * 65)
    print("Test records:", len(rows))

    for index, payload in enumerate(rows, 1):
        started = time.perf_counter()

        result = make_decision(payload)

        latencies.append(
            (time.perf_counter() - started) * 1000
        )

        audited.append(result["decision"])

        policy_overrides += int(
            result["policy_override"]
        )

        conflicts += int(
            result["conflict_count"] > 0
        )

        if index % 250 == 0:
            print(f"Evaluated {index}/{len(rows)}")

    baseline_metrics = summarize(baseline, y_test)

    threshold_metrics = summarize(
        threshold_only, y_test
    )

    trustchain_metrics = summarize(
        audited, y_test
    )

    old_unsafe = baseline_metrics["unsafe_approvals"]
    new_unsafe = trustchain_metrics["unsafe_approvals"]

    reduction = (
        100 * (old_unsafe - new_unsafe) / old_unsafe
        if old_unsafe else None
    )

    report = {
        "dataset_type": "synthetic",
        "evaluation_records": len(rows),
        "model": bundle["name"],
        "baseline_ml": baseline_metrics,
        "threshold_only": threshold_metrics,
        "trustchain_ai": trustchain_metrics,
        "unsafe_approval_reduction_percent": reduction,
        "policy_overrides": policy_overrides,
        "conflicting_evidence_cases": conflicts,
        "decision_engine_latency_ms": {
            "mean": float(np.mean(latencies)),
            "median": float(np.median(latencies)),
            "p95": float(np.percentile(latencies, 95)),
            "maximum": float(np.max(latencies))
        },
        "adaptive_feedback_enabled": False,
        "audit_database_writes": False,
        "limitations": [
            "Synthetic held-out dataset",
            "Human review outcomes are not assumed",
            "Complete original test features used",
            "Historical adaptive learning excluded",
            "Latency excludes HTTP and database writes"
        ]
    }

    output = ROOT / "reports" / "evaluation.json"

    output.parent.mkdir(exist_ok=True)

    output.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print(json.dumps(report, indent=2))
    print("Evaluation report saved:", output)


if __name__ == "__main__":
    main()
