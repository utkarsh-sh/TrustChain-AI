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

        result = apply_adaptive_confidence(result)

        result["evidence_graph"] = build_evidence_graph(result)

        result["audit"] = record_decision(result)

        return jsonify(result)

    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503



from engine.audit_engine import (
    record_decision,
    get_decision,
    list_decisions,
    verify_chain,
    get_statistics
)

from engine.evidence_graph import build_evidence_graph

from flask import Response


@app.get("/api/audit/history")
def api_audit_history():
    try:
        limit = int(request.args.get("limit", 50))

        return jsonify({
            "records": list_decisions(limit)
        })

    except ValueError:
        return jsonify({
            "error": "Invalid limit"
        }), 400


@app.get("/api/audit/verify")
def api_audit_verify():
    return jsonify(verify_chain())


@app.post("/api/audit/verify")
def api_audit_verify_checkpoint():
    body = request.get_json(silent=True)

    if not isinstance(body, dict):
        return jsonify({
            "error": "Checkpoint object required"
        }), 400

    try:
        return jsonify(verify_chain(body))

    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.get("/api/audit/<decision_id>")
def api_audit_record(decision_id):
    result = get_decision(decision_id)

    if result is None:
        return jsonify({
            "error": "Decision not found"
        }), 404

    return jsonify(result)


@app.get("/api/audit/<decision_id>/graph")
def api_audit_graph(decision_id):
    result = get_decision(decision_id)

    if result is None:
        return jsonify({
            "error": "Decision not found"
        }), 404

    graph = result.get("evidence_graph")

    if graph is None:
        graph = build_evidence_graph(result)

    return jsonify(graph)


@app.get("/api/audit/<decision_id>/export")
def api_audit_export(decision_id):
    result = get_decision(decision_id)

    if result is None:
        return jsonify({
            "error": "Decision not found"
        }), 404

    return Response(
        json.dumps(result, indent=2),
        mimetype="application/json",
        headers={
            "Content-Disposition":
                f'attachment; filename="audit-{decision_id}.json"'
        }
    )


@app.get("/api/audit/statistics")
def api_audit_statistics():
    return jsonify(get_statistics())



from engine.adaptive_engine import apply_adaptive_confidence

from engine.feedback_engine import (
    submit_feedback,
    get_feedback,
    get_feedback_statistics,
    get_reliability,
    feedback_records
)


@app.post("/api/feedback/<decision_id>")
def api_submit_feedback(decision_id):
    body = request.get_json(silent=True)

    if not isinstance(body, dict):
        return jsonify({"error": "JSON object required"}), 400

    try:
        result = submit_feedback(
            decision_id,
            body.get("actual_outcome"),
            body.get("notes", "")
        )

        return jsonify(result), 201

    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404

    except ValueError as exc:
        status = 409 if "already exists" in str(exc) else 400
        return jsonify({"error": str(exc)}), status

    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503


@app.get("/api/feedback/statistics")
def api_feedback_statistics():
    try:
        return jsonify(get_feedback_statistics())

    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503


@app.get("/api/feedback/history")
def api_feedback_history():
    try:
        return jsonify({"records": feedback_records()})

    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503


@app.get("/api/feedback/reliability")
def api_feedback_reliability():
    try:
        return jsonify({
            "overall": get_reliability(),
            "legitimate": get_reliability("LEGITIMATE"),
            "malicious": get_reliability("MALICIOUS")
        })

    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503


@app.get("/api/feedback/<decision_id>")
def api_get_feedback(decision_id):
    result = get_feedback(decision_id)

    if result is None:
        return jsonify({"error": "Feedback not found"}), 404

    return jsonify(result)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
