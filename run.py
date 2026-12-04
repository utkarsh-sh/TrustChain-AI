from flask import Flask, jsonify

app = Flask(__name__)

@app.get("/")
def home():
    return """
    <html>
    <head>
        <title>TrustChain AI</title>
        <style>
            body {
                background: #0b1120;
                color: #e2e8f0;
                font-family: Arial, sans-serif;
                padding: 60px;
            }
            h1 {
                color: #38bdf8;
                font-size: 48px;
            }
            .status {
                color: #34d399;
            }
            p {
                line-height: 1.7;
            }
        </style>
    </head>
    <body>
        <h1>TrustChain AI</h1>
        <h2>Self-Auditing Decision Intelligence</h2>
        <p>Explainable. Verifiable. Accountable.</p>
        <p class="status">System Online</p>
        <p>SNH-AI-05 | SpectoV National Hackathon 2026</p>
    </body>
    </html>
    """

@app.get("/api/health")
def health():
    return jsonify({
        "project": "TrustChain AI",
        "challenge": "SNH-AI-05",
        "status": "online",
        "version": "0.1.0"
    })


from flask import request
from pathlib import Path
import json

from engine.decision_engine import predict_risk


@app.post("/api/predict")
def api_predict():
    if not request.is_json:
        return jsonify({
            "error": "JSON request required"
        }), 415

    try:
        result = predict_risk(request.get_json())
        return jsonify(result)

    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503


@app.get("/api/model/metrics")
def api_model_metrics():
    path = (
        Path(__file__).resolve().parent
        / "models"
        / "metrics.json"
    )

    if not path.exists():
        return jsonify({
            "error": "Model metrics unavailable"
        }), 503

    return jsonify(
        json.loads(path.read_text(encoding="utf-8"))
    )



from engine.orchestrator import make_decision


@app.post("/api/decision")
def api_decision():
    if not request.is_json:
        return jsonify({"error": "JSON required"}), 415

    try:
        body = request.get_json()

        if not isinstance(body, dict):
            raise ValueError("A JSON object is required.")

        if "features" in body:
            features = body["features"]
            reports = body.get("source_reports")
        else:
            features = body
            reports = None

        result = make_decision(features, reports)

        return jsonify(result)

    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
