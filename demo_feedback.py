import json
import tempfile

from pathlib import Path

from engine import audit_engine

from engine.orchestrator import make_decision

from engine.feedback_engine import (
    submit_feedback,
    get_feedback_statistics,
    get_reliability
)

from engine.adaptive_engine import apply_adaptive_confidence


NORMAL = {
    "identity_verified": 1,
    "mfa_enabled": 1,
    "device_trusted": 1,
    "network_risk": 0.05,
    "behavior_anomaly": 0.05,
    "failed_logins": 0,
    "location_change": 0,
    "off_hours": 0,
    "resource_sensitivity": 1,
    "account_age_days": 800,
    "session_anomaly": 0.05
}


def new_decision():
    result = apply_adaptive_confidence(
        make_decision(NORMAL)
    )

    result["audit"] = audit_engine.record_decision(result)

    return result


def main():
    original_db = audit_engine.DB_PATH

    print("=" * 65)
    print("TRUSTCHAIN AI - ADAPTIVE LEARNING EXPERIMENT")
    print("=" * 65)

    with tempfile.TemporaryDirectory() as folder:

        try:
            audit_engine.DB_PATH = (
                Path(folder) / "learning_demo.db"
            )

            initial = new_decision()

            print("\nBEFORE FEEDBACK")
            print("Decision:", initial["decision"])
            print(
                "Confidence:",
                initial["decision_confidence"]
            )
            print(
                "Reliability:",
                get_reliability("LEGITIMATE")
            )

            current = initial

            for number in range(1, 6):

                feedback = submit_feedback(
                    current["decision_id"],
                    "MALICIOUS",
                    "Simulated malicious outcome"
                )

                print(f"\nFEEDBACK EVENT {number}")

                print(
                    "Prediction correct:",
                    feedback["prediction_correct"]
                )

                print(
                    "Error:",
                    feedback["error_attribution"]["error_type"]
                )

                print(
                    "Action assessment:",
                    feedback["action_assessment"]
                )

                current = new_decision()

                print(
                    "Updated reliability:",
                    get_reliability(
                        "LEGITIMATE"
                    )["estimated_reliability"]
                )

                print(
                    "New confidence:",
                    current["decision_confidence"]
                )

                print(
                    "Next decision:",
                    current["decision"]
                )

            print("\nFINAL ADAPTIVE RESULT")

            print(json.dumps(
                current["adaptive_learning"],
                indent=2
            ))

            print("\nERROR ATTRIBUTION")

            print(json.dumps(
                feedback["error_attribution"],
                indent=2
            ))

            print("\nFEEDBACK STATISTICS")

            print(json.dumps(
                get_feedback_statistics(),
                indent=2
            ))

            print(
                "\nAudit integrity:",
                audit_engine.verify_chain()["valid"]
            )

            assert current["decision"] == "REVIEW"

        finally:
            audit_engine.DB_PATH = original_db

    print("\nOriginal database preserved.")

    print("ADAPTIVE LEARNING DEMONSTRATION COMPLETED")


if __name__ == "__main__":
    main()
