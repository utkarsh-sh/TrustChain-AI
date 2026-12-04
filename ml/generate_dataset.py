from pathlib import Path
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

FEATURES = [
    "identity_verified",
    "mfa_enabled",
    "device_trusted",
    "network_risk",
    "behavior_anomaly",
    "failed_logins",
    "location_change",
    "off_hours",
    "resource_sensitivity",
    "account_age_days",
    "session_anomaly"
]


def generate_dataset(n=20000, seed=42):
    rng = np.random.default_rng(seed)

    df = pd.DataFrame({
        "identity_verified": rng.binomial(1, 0.88, n),
        "mfa_enabled": rng.binomial(1, 0.80, n),
        "device_trusted": rng.binomial(1, 0.75, n),
        "network_risk": rng.beta(2, 4, n),
        "behavior_anomaly": rng.beta(2, 4, n),
        "failed_logins": rng.poisson(2, n).clip(0, 20),
        "location_change": rng.binomial(1, 0.18, n),
        "off_hours": rng.binomial(1, 0.25, n),
        "resource_sensitivity": rng.integers(1, 4, n),
        "account_age_days": rng.integers(1, 1500, n),
        "session_anomaly": rng.beta(2, 5, n)
    })

    logit = (
        -5.2
        + 1.8 * (1 - df["identity_verified"])
        + 1.3 * (1 - df["mfa_enabled"])
        + 1.6 * (1 - df["device_trusted"])
        + 2.5 * df["network_risk"]
        + 3.0 * df["behavior_anomaly"]
        + 0.22 * df["failed_logins"]
        + 1.0 * df["location_change"]
        + 0.6 * df["off_hours"]
        + 0.25 * df["resource_sensitivity"]
        - 0.0005 * df["account_age_days"]
        + 2.0 * df["session_anomaly"]
        + 1.2 * df["network_risk"] * df["behavior_anomaly"]
        + rng.normal(0, 0.5, n)
    )

    probability = 1 / (1 + np.exp(-logit))

    df["is_malicious"] = rng.binomial(1, probability)

    return df


if __name__ == "__main__":
    df = generate_dataset()

    output = ROOT / "data" / "access_events.csv"
    output.parent.mkdir(parents=True, exist_ok=True)

    df.to_csv(output, index=False)

    print("=" * 55)
    print("TRUSTCHAIN AI - DATASET GENERATION")
    print("=" * 55)
    print(f"Total records: {len(df)}")
    print(f"Input features: {len(FEATURES)}")
    print(f"Legitimate: {(df.is_malicious == 0).sum()}")
    print(f"Malicious: {(df.is_malicious == 1).sum()}")
    print(f"Missing values: {df.isnull().sum().sum()}")
    print(f"Dataset saved: {output}")
    print("SUCCESS")
