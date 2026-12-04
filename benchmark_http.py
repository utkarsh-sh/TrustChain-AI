import json
import time
import tempfile
import threading
import urllib.request

from pathlib import Path

import numpy as np

from werkzeug.serving import make_server
from engine import audit_engine
from run import app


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


def benchmark(url, payload=None, requests=30):
    latencies = []
    successful = 0
    errors = []

    for _ in range(requests):
        started = time.perf_counter()

        try:
            body = (
                json.dumps(payload).encode("utf-8")
                if payload is not None else None
            )

            request = urllib.request.Request(
                url,
                data=body,
                headers={
                    "Content-Type": "application/json"
                }
            )

            with urllib.request.urlopen(
                request, timeout=30
            ) as response:

                response.read()

                if response.status == 200:
                    successful += 1

                    latencies.append(
                        (time.perf_counter() - started)
                        * 1000
                    )

        except Exception as exc:
            errors.append(str(exc))

    return {
        "requests": requests,
        "successful": successful,
        "failed": requests - successful,
        "mean_ms": float(
            np.mean(latencies)
        ) if latencies else None,
        "p95_ms": float(
            np.percentile(latencies, 95)
        ) if latencies else None,
        "errors": errors
    }


def main():
    original_db = audit_engine.DB_PATH

    with tempfile.TemporaryDirectory() as folder:

        audit_engine.DB_PATH = (
            Path(folder) / "benchmark.db"
        )

        server = make_server(
            "127.0.0.1",
            0,
            app,
            threaded=True
        )

        worker = threading.Thread(
            target=server.serve_forever,
            daemon=True
        )

        worker.start()

        base = (
            f"http://127.0.0.1:{server.server_port}"
        )

        try:
            benchmark(
                base + "/api/predict",
                NORMAL,
                requests=3
            )

            benchmark(
                base + "/api/decision",
                NORMAL,
                requests=3
            )

            report = {
                "health": benchmark(
                    base + "/api/health"
                ),
                "ml_prediction": benchmark(
                    base + "/api/predict", NORMAL
                ),
                "audited_decision": benchmark(
                    base + "/api/decision", NORMAL
                ),
                "audit_statistics": benchmark(
                    base + "/api/audit/statistics"
                )
            }

            report["total_requests"] = sum(
                value["requests"]
                for value in report.values()
            )

            report["successful_requests"] = sum(
                value["successful"]
                for value in report.values()
                if isinstance(value, dict)
            )

            report["audit_integrity"] = (
                audit_engine.verify_chain()["valid"]
            )

            report["environment"] = (
                "Sequential localhost HTTP benchmark"
            )

            output = Path("reports/http_benchmark.json")

            output.parent.mkdir(exist_ok=True)

            output.write_text(
                json.dumps(report, indent=2),
                encoding="utf-8"
            )

            print("\n" + "=" * 65)
            print("HTTP BENCHMARK RESULTS")
            print("=" * 65)
            print(json.dumps(report, indent=2))

        finally:
            server.shutdown()
            worker.join(timeout=10)
            server.server_close()

            audit_engine.DB_PATH = original_db

    print("Original database preserved.")


if __name__ == "__main__":
    main()
